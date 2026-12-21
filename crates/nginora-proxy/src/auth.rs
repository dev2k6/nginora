//! Gateway and HTTP Basic authentication primitives (`auth_basic`, `auth_jwt`,
//! `auth_apikey`, and `auth_hmac`).
//!
//! Design invariants enforced here:
//! - `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`/unchecked indexing.
//! - Zero blocking I/O or slow password-hashing on Tokio worker threads: htpasswd file reads
//!   and expensive password KDFs (`$2a$`/`$2b$`/`$2y$`, `$5$`, `$6$`, `$apr1$`) run on
//!   `tokio::task::spawn_blocking` on cache miss.
//! - Fixed-capacity sharded SHA-256 `(entry_hash, user, pass) -> bool` memoization cache with
//!   `subtle::ConstantTimeEq` and short-lived synchronous shard locks (never held across `.await`).
//! - Dual TLS feature compatibility: JWT asymmetric verification (`RS256`/`RS384`/`RS512`,
//!   `ES256`/`ES384`, `EdDSA`) uses `openssl::sign::Verifier` under `tls-openssl` and
//!   `rustls::crypto::ring::default_provider().signature_verification_algorithms` under
//!   `tls-rustls`.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::AHashMap;
use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL_NO_PAD};
use crossbeam_utils::CachePadded;
use hmac::{Hmac, Mac};
use http::HeaderName;
use md5::Md5;
use nginora_config::{
    AuthApiKeyConfig, AuthBasicConfig, AuthHmacConfig, AuthJwtConfig, default_upstream_deny_cidrs,
};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::upstream::{canonicalize_ssrf_ip, check_ssrf_cidrs};

#[cfg(feature = "tls-openssl")]
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Public},
    rsa::Rsa,
    sign::Verifier,
};
#[cfg(all(not(feature = "tls-openssl"), feature = "tls-rustls"))]
use rustls::SignatureScheme;

/// Default JWT clock-skew tolerance in seconds (`exp` / `nbf` validation).
pub const DEFAULT_JWT_CLOCK_SKEW_SECS: u64 = 60;

/// Maximum bcrypt cost accepted by [`HtpasswdVerifier`] to guard against CPU exhaustion.
pub const MAX_BCRYPT_COST: u32 = 14;

/// Maximum `$5$` / `$6$` rounds accepted by [`HtpasswdVerifier`] to guard against CPU exhaustion.
pub const MAX_SHA_CRYPT_ROUNDS: u32 = 100_000;

/// Maximum password length accepted by [`HtpasswdVerifier`] (`NGN-AUDIT-017`).
pub const MAX_HTPASSWD_PASSWORD_BYTES: usize = 4_096;

/// Maximum `.htpasswd` file size accepted by the file-loading APIs.
pub const MAX_HTPASSWD_FILE_BYTES: usize = 1024 * 1024;

/// Maximum size of a PEM/JWK file loaded by `auth_jwt_key_file`.
const MAX_JWT_KEY_FILE_BYTES: usize = 1024 * 1024;

/// Maximum concurrent password KDF verifications offloaded to `spawn_blocking`.
const MAX_HTPASSWD_KDF_CONCURRENCY: usize = 16;

/// Maximum JWKS HTTP response payload size (1 MiB) (`NGN-AUDIT-015`).
const MAX_JWKS_BODY_BYTES: usize = 1024 * 1024;

/// Minimum cooldown between demand-driven JWKS refreshes (`NGN-AUDIT-015`).
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(5);

/// Maximum bounded replay cache entries retained by [`HmacAuthenticator`] (`NGN-AUDIT-017`).
const MAX_HMAC_REPLAY_ENTRIES: usize = 16_384;

/// Number of shards in [`HtpasswdCache`].
const HTPASSWD_CACHE_SHARDS: usize = 64;

/// Maximum cached verification entries per shard (`64 * 64 = 4096` total).
const HTPASSWD_CACHE_PER_SHARD: usize = 64;

/// Standard `crypt(3)` base64 alphabet used by `$apr1$`, `$5$`, and `$6$`.
const CRYPT_ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// OpenBSD `bcrypt` base64 alphabet (distinct from `CRYPT_ITOA64`).
const BCRYPT_ITOA64: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Initial Blowfish `P` array (fractional digits of pi).
const BLOWFISH_P_INIT: [u32; 18] = [
    0x243f_6a88,
    0x85a3_08d3,
    0x1319_8a2e,
    0x0370_7344,
    0xa409_3822,
    0x299f_31d0,
    0x082e_fa98,
    0xec4e_6c89,
    0x4528_21e6,
    0x38d0_1377,
    0xbe54_66cf,
    0x34e9_0c6c,
    0xc0ac_29b7,
    0xc97c_50dd,
    0x3f84_d5b5,
    0xb547_0917,
    0x9216_d5d9,
    0x8979_fb1b,
];

/// Initial Blowfish `S` boxes (fractional digits of pi).
const BLOWFISH_S_INIT: [[u32; 256]; 4] = [
    [
        0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed, 0x6a267e96, 0xba7c9045,
        0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16, 0x636920d8, 0x71574e69,
        0xa458fea3, 0xf4933d7e, 0x0d95748f, 0x728eb658, 0x718bcd58, 0x82154aee, 0x7b54a41d,
        0xc25a59b5, 0x9c30d539, 0x2af26013, 0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef,
        0x8e79dcb0, 0x603a180e, 0x6c9e0e8b, 0xb01e8a3e, 0xd71577c1, 0xbd314b27, 0x78af2fda,
        0x55605c60, 0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440, 0x55ca396a, 0x2aab10b6,
        0xb4cc5c34, 0x1141e8ce, 0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a, 0x2ba9c55d,
        0x741831f6, 0xce5c3e16, 0x9b87931e, 0xafd6ba33, 0x6c24cf5c, 0x7a325381, 0x28958677,
        0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193, 0x61d809cc, 0xfb21a991, 0x487cac60,
        0x5dec8032, 0xef845d5d, 0xe98575b1, 0xdc262302, 0xeb651b88, 0x23893e81, 0xd396acc5,
        0x0f6d6ff3, 0x83f44239, 0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e, 0x21c66842,
        0xf6e96c9a, 0x670c9c61, 0xabd388f0, 0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
        0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98, 0xa1f1651d, 0x39af0176, 0x66ca593e,
        0x82430e88, 0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe, 0xe06f75d8, 0x85c12073,
        0x401a449f, 0x56c16aa6, 0x4ed3aa62, 0x363f7706, 0x1bfedf72, 0x429b023d, 0x37d0d724,
        0xd00a1248, 0xdb0fead3, 0x49f1c09b, 0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7,
        0xe3fe501a, 0xb6794c3b, 0x976ce0bd, 0x04c006ba, 0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2,
        0x196a2463, 0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f, 0x6dfc511f, 0x9b30952c,
        0xcc814544, 0xaf5ebd09, 0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3, 0xc0cba857,
        0x45c8740f, 0xd20b5f39, 0xb9d3fbdb, 0x5579c0bd, 0x1a60320a, 0xd6a100c6, 0x402c7279,
        0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8, 0x3c7516df, 0xfd616b15, 0x2f501ec8,
        0xad0552ab, 0x323db5fa, 0xfd238760, 0x53317b48, 0x3e00df82, 0x9e5c57bb, 0xca6f8ca0,
        0x1a87562e, 0xdf1769db, 0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573, 0x695b27b0,
        0xbbca58c8, 0xe1ffa35d, 0xb8f011a0, 0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
        0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790, 0xe1ddf2da, 0xa4cb7e33, 0x62fb1341,
        0xcee4c6e8, 0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4, 0x95dbda4d, 0xae909198,
        0xeaad8e71, 0x6b93d5a0, 0xd08ed1d0, 0xafc725e0, 0x8e3c5b2f, 0x8e7594b7, 0x8ff6e2fb,
        0xf2122b64, 0x8888b812, 0x900df01c, 0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad,
        0x2f2f2218, 0xbe0e1777, 0xea752dfe, 0x8b021fa1, 0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6,
        0xce89e299, 0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9, 0x165fa266, 0x80957705,
        0x93cc7314, 0x211a1477, 0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf, 0xebcdaf0c,
        0x7b3e89a0, 0xd6411bd3, 0xae1e7e49, 0x00250e2d, 0x2071b35e, 0x226800bb, 0x57b8e0af,
        0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa, 0x78c14389, 0xd95a537f, 0x207d5ba2,
        0x02e5b9c5, 0x83260376, 0x6295cfa9, 0x11c81968, 0x4e734a41, 0xb3472dca, 0x7b14a94a,
        0x1b510052, 0x9a532915, 0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400, 0x08ba6fb5,
        0x571be91f, 0xf296ec6b, 0x2a0dd915, 0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
        0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a,
    ],
    [
        0x4b7a70e9, 0xb5b32944, 0xdb75092e, 0xc4192623, 0xad6ea6b0, 0x49a7df7d, 0x9cee60b8,
        0x8fedb266, 0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1, 0x193602a5, 0x75094c29,
        0xa0591340, 0xe4183a3e, 0x3f54989a, 0x5b429d65, 0x6b8fe4d6, 0x99f73fd6, 0xa1d29c07,
        0xefe830f5, 0x4d2d38e6, 0xf0255dc1, 0x4cdd2086, 0x8470eb26, 0x6382e9c6, 0x021ecc5e,
        0x09686b3f, 0x3ebaefc9, 0x3c971814, 0x6b6a70a1, 0x687f3584, 0x52a0e286, 0xb79c5305,
        0xaa500737, 0x3e07841c, 0x7fdeae5c, 0x8e7d44ec, 0x5716f2b8, 0xb03ada37, 0xf0500c0d,
        0xf01c1f04, 0x0200b3ff, 0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd, 0xd19113f9,
        0x7ca92ff6, 0x94324773, 0x22f54701, 0x3ae5e581, 0x37c2dadc, 0xc8b57634, 0x9af3dda7,
        0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41, 0xe238cd99, 0x3bea0e2f, 0x3280bba1,
        0x183eb331, 0x4e548b38, 0x4f6db908, 0x6f420d03, 0xf60a04bf, 0x2cb81290, 0x24977c79,
        0x5679b072, 0xbcaf89af, 0xde9a771f, 0xd9930810, 0xb38bae12, 0xdccf3f2e, 0x5512721f,
        0x2e6b7124, 0x501adde6, 0x9f84cd87, 0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c,
        0xec7aec3a, 0xdb851dfa, 0x63094366, 0xc464c3d2, 0xef1c1847, 0x3215d908, 0xdd433b37,
        0x24c2ba16, 0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd, 0x71dff89e, 0x10314e55,
        0x81ac77d6, 0x5f11199b, 0x043556f1, 0xd7a3c76b, 0x3c11183b, 0x5924a509, 0xf28fe6ed,
        0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e, 0x86e34570, 0xeae96fb1, 0x860e5e0a, 0x5a3e2ab3,
        0x771fe71c, 0x4e3d06fa, 0x2965dcb9, 0x99e71d0f, 0x803e89d6, 0x5266c825, 0x2e4cc978,
        0x9c10b36a, 0xc6150eba, 0x94e2ea78, 0xa5fc3c53, 0x1e0a2df4, 0xf2f74ea7, 0x361d2b3d,
        0x1939260f, 0x19c27960, 0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66, 0xe3bc4595,
        0xa67bc883, 0xb17f37d1, 0x018cff28, 0xc332ddef, 0xbe6c5aa5, 0x65582185, 0x68ab9802,
        0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84, 0x1521b628, 0x29076170, 0xecdd4775,
        0x619f1510, 0x13cca830, 0xeb61bd96, 0x0334fe1e, 0xaa0363cf, 0xb5735c90, 0x4c70a239,
        0xd59e9e0b, 0xcbaade14, 0xeecc86bc, 0x60622ca7, 0x9cab5cab, 0xb2f3846e, 0x648b1eaf,
        0x19bdf0ca, 0xa02369b9, 0x655abb50, 0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7,
        0x9b540b19, 0x875fa099, 0x95f7997e, 0x623d7da8, 0xf837889a, 0x97e32d77, 0x11ed935f,
        0x16681281, 0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99, 0x57f584a5, 0x1b227263,
        0x9b83c3ff, 0x1ac24696, 0xcdb30aeb, 0x532e3054, 0x8fd948e4, 0x6dbc3128, 0x58ebf2ef,
        0x34c6ffea, 0xfe28ed61, 0xee7c3c73, 0x5d4a14d9, 0xe864b7e3, 0x42105d14, 0x203e13e0,
        0x45eee2b6, 0xa3aaabea, 0xdb6c4f15, 0xfacb4fd0, 0xc742f442, 0xef6abbb5, 0x654f3b1d,
        0x41cd2105, 0xd81e799e, 0x86854dc7, 0xe44b476a, 0x3d816250, 0xcf62a1f2, 0x5b8d2646,
        0xfc8883a0, 0xc1c7b6a3, 0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285, 0x095bbf00,
        0xad19489d, 0x1462b174, 0x23820e00, 0x58428d2a, 0x0c55f5ea, 0x1dadf43e, 0x233f7061,
        0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb, 0x7cde3759, 0xcbee7460, 0x4085f2a7,
        0xce77326e, 0xa6078084, 0x19f8509e, 0xe8efd855, 0x61d99735, 0xa969a7aa, 0xc50c06c2,
        0x5a04abfc, 0x800bcadc, 0x9e447a2e, 0xc3453484, 0xfdd56705, 0x0e1e9ec9, 0xdb73dbd3,
        0x105588cd, 0x675fda79, 0xe3674340, 0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20,
        0x153e21e7, 0x8fb03d4a, 0xe6e39f2b, 0xdb83adf7,
    ],
    [
        0xe93d_5a68,
        0x9481_40f7,
        0xf64c_261c,
        0x9469_2934,
        0x4115_20f7,
        0x7602_d4f7,
        0xbcf4_6b2e,
        0xd4a2_0068,
        0xd408_2471,
        0x3320_f46a,
        0x43b7_d4b7,
        0x5000_61af,
        0x1e39_f62e,
        0x9724_4546,
        0x1421_4f74,
        0xbf8b_8840,
        0x4d95_fc1d,
        0x96b5_91af,
        0x70f4_ddd3,
        0x66a0_2f45,
        0xbfbc_09ec,
        0x03bd_9785,
        0x7fac_6dd0,
        0x31cb_8504,
        0x96eb_27b3,
        0x55fd_3941,
        0xda25_47e6,
        0xabca_0a9a,
        0x2850_7825,
        0x5304_29f4,
        0x0a2c_86da,
        0xe9b6_6dfb,
        0x68dc_1462,
        0xd748_6900,
        0x680e_c0a4,
        0x27a1_8dee,
        0x4f3f_fea2,
        0xe887_ad8c,
        0xb58c_e006,
        0x7af4_d6b6,
        0xaace_1e7c,
        0xd337_5fec,
        0xce78_a399,
        0x406b_2a42,
        0x20fe_9e35,
        0xd9f3_85b9,
        0xee39_d7ab,
        0x3b12_4e8b,
        0x1dc9_faf7,
        0x4b6d_1856,
        0x26a3_6631,
        0xeae3_97b2,
        0x3a6e_fa74,
        0xdd5b_4332,
        0x6841_e7f7,
        0xca78_20fb,
        0xfb0a_f54e,
        0xd8fe_b397,
        0x4540_56ac,
        0xba48_9527,
        0x5553_3a3a,
        0x2083_8d87,
        0xfe6b_a9b7,
        0xd096_954b,
        0x55a8_67bc,
        0xa115_9a58,
        0xcca9_2963,
        0x99e1_db33,
        0xa62a_4a56,
        0x3f31_25f9,
        0x5ef4_7e1c,
        0x9029_317c,
        0xfdf8_e802,
        0x0427_2f70,
        0x80bb_155c,
        0x0528_2ce3,
        0x95c1_1548,
        0xe4c6_6d22,
        0x48c1_133f,
        0xc70f_86dc,
        0x07f9_c9ee,
        0x4104_1f0f,
        0x4047_79a4,
        0x5d88_6e17,
        0x325f_51eb,
        0xd59b_c0d1,
        0xf2bc_c18f,
        0x4111_3564,
        0x257b_7834,
        0x602a_9c60,
        0xdff8_e8a3,
        0x1f63_6c1b,
        0x0e12_b4c2,
        0x02e1_329e,
        0xaf66_4fd1,
        0xcad1_8115,
        0x6b23_95e0,
        0x333e_92e1,
        0x3b24_0b62,
        0xeebe_b922,
        0x85b2_a20e,
        0xe6ba_0d99,
        0xde72_0c8c,
        0x2da2_f728,
        0xd012_7845,
        0x95b7_94fd,
        0x647d_0862,
        0xe7cc_f5f0,
        0x5449_a36f,
        0x877d_48fa,
        0xc39d_fd27,
        0xf33e_8d1e,
        0x0a47_6341,
        0x992e_ff74,
        0x3a6f_6eab,
        0xf4f8_fd37,
        0xa812_dc60,
        0xa1eb_ddf8,
        0x991b_e14c,
        0xdb6e_6b0d,
        0xc67b_5510,
        0x6d67_2c37,
        0x2765_d43b,
        0xdcd0_e804,
        0xf129_0dc7,
        0xcc00_ffa3,
        0xb539_0f92,
        0x690f_ed0b,
        0x667b_9ffb,
        0xcedb_7d9c,
        0xa091_cf0b,
        0xd915_5ea3,
        0xbb13_2f88,
        0x515b_ad24,
        0x7b94_79bf,
        0x763b_d6eb,
        0x3739_2eb3,
        0xcc11_5979,
        0x8026_e297,
        0xf42e_312d,
        0x6842_ada7,
        0xc66a_2b3b,
        0x1275_4ccc,
        0x782e_f11c,
        0x6a12_4237,
        0xb792_51e7,
        0x06a1_bbe6,
        0x4bfb_6350,
        0x1a6b_1018,
        0x11ca_edfa,
        0x3d25_bdd8,
        0xe2e1_c3c9,
        0x4442_1659,
        0x0a12_1386,
        0xd90c_ec6e,
        0xd5ab_ea2a,
        0x64af_674e,
        0xda86_a85f,
        0xbebf_e988,
        0x64e4_c3fe,
        0x9dbc_8057,
        0xf0f7_c086,
        0x6078_7bf8,
        0x6003_604d,
        0xd1fd_8346,
        0xf638_1fb0,
        0x7745_ae04,
        0xd736_fccc,
        0x8342_6b33,
        0xf01e_ab71,
        0xb080_4187,
        0x3c00_5e5f,
        0x77a0_57be,
        0xbde8_ae24,
        0x5546_4299,
        0xbf58_2e61,
        0x4e58_f48f,
        0xf2dd_fda2,
        0xf474_ef38,
        0x8789_bdc2,
        0x5366_f9c3,
        0xc8b3_8e74,
        0xb475_f255,
        0x46fc_d9b9,
        0x7aeb_2661,
        0x8b1d_df84,
        0x846a_0e79,
        0x915f_95e2,
        0x466e_598e,
        0x20b4_5770,
        0x8cd5_5591,
        0xc902_de4c,
        0xb90b_ace1,
        0xbb82_05d0,
        0x11a8_6248,
        0x7574_a99e,
        0xb77f_19b6,
        0xe0a9_dc09,
        0x662d_09a1,
        0xc432_4633,
        0xe85a_1f02,
        0x09f0_be8c,
        0x4a99_a025,
        0x1d6e_fe10,
        0x1ab9_3d1d,
        0x0ba5_a4df,
        0xa186_f20f,
        0x2868_f169,
        0xdcb7_da83,
        0x5739_06fe,
        0xa1e2_ce9b,
        0x4fcd_7f52,
        0x5011_5e01,
        0xa706_83fa,
        0xa002_b5c4,
        0x0de6_d027,
        0x9af8_8c27,
        0x773f_8641,
        0xc360_4c06,
        0x61a8_06b5,
        0xf017_7a28,
        0xc0f5_86e0,
        0x0060_58aa,
        0x30dc_7d62,
        0x11e6_9ed7,
        0x2338_ea63,
        0x53c2_dd94,
        0xc2c2_1634,
        0xbbcb_ee56,
        0x90bc_b6de,
        0xebfc_7da1,
        0xce59_1d76,
        0x6f05_e409,
        0x4b7c_0188,
        0x3972_0a3d,
        0x7c92_7c24,
        0x86e3_725f,
        0x724d_9db9,
        0x1ac1_5bb4,
        0xd39e_b8fc,
        0xed54_5578,
        0x08fc_a5b5,
        0xd83d_7cd3,
        0x4dad_0fc4,
        0x1e50_ef5e,
        0xb161_e6f8,
        0xa285_14d9,
        0x6c51_133c,
        0x6fd5_c7e7,
        0x56e1_4ec4,
        0x362a_bfce,
        0xddc6_c837,
        0xd79a_3234,
        0x9263_8212,
        0x670e_fa8e,
        0x4060_00e0,
    ],
    [
        0x3a39_ce37,
        0xd3fa_f5cf,
        0xabc2_7737,
        0x5ac5_2d1b,
        0x5cb0_679e,
        0x4fa3_3742,
        0xd382_2740,
        0x99bc_9bbe,
        0xd511_8e9d,
        0xbf0f_7315,
        0xd62d_1c7e,
        0xc700_c47b,
        0xb78c_1b6b,
        0x21a1_9045,
        0xb26e_b1be,
        0x6a36_6eb4,
        0x5748_ab2f,
        0xbc94_6e79,
        0xc6a3_76d2,
        0x6549_c2c8,
        0x530f_f8ee,
        0x468d_de7d,
        0xd573_0a1d,
        0x4cd0_4dc6,
        0x2939_bbdb,
        0xa9ba_4650,
        0xac95_26e8,
        0xbe5e_e304,
        0xa1fa_d5f0,
        0x6a2d_519a,
        0x63ef_8ce2,
        0x9a86_ee22,
        0xc089_c2b8,
        0x4324_2ef6,
        0xa51e_03aa,
        0x9cf2_d0a4,
        0x83c0_61ba,
        0x9be9_6a4d,
        0x8fe5_1550,
        0xba64_5bd6,
        0x2826_a2f9,
        0xa73a_3ae1,
        0x4ba9_9586,
        0xef55_62e9,
        0xc72f_efd3,
        0xf752_f7da,
        0x3f04_6f69,
        0x77fa_0a59,
        0x80e4_a915,
        0x87b0_8601,
        0x9b09_e6ad,
        0x3b3e_e593,
        0xe990_fd5a,
        0x9e34_d797,
        0x2cf0_b7d9,
        0x022b_8b51,
        0x96d5_ac3a,
        0x017d_a67d,
        0xd1cf_3ed6,
        0x7c7d_2d28,
        0x1f9f_25cf,
        0xadf2_b89b,
        0x5ad6_b472,
        0x5a88_f54c,
        0xe029_ac71,
        0xe019_a5e6,
        0x47b0_acfd,
        0xed93_fa9b,
        0xe8d3_c48d,
        0x283b_57cc,
        0xf8d5_6629,
        0x7913_2e28,
        0x785f_0191,
        0xed75_6055,
        0xf796_0e44,
        0xe3d3_5e8c,
        0x1505_6dd4,
        0x88f4_6dba,
        0x03a1_6125,
        0x0564_f0bd,
        0xc3eb_9e15,
        0x3c90_57a2,
        0x9727_1aec,
        0xa93a_072a,
        0x1b3f_6d9b,
        0x1e63_21f5,
        0xf59c_66fb,
        0x26dc_f319,
        0x7533_d928,
        0xb155_fdf5,
        0x0356_3482,
        0x8aba_3cbb,
        0x2851_7711,
        0xc20a_d9f8,
        0xabcc_5167,
        0xccad_925f,
        0x4de8_1751,
        0x3830_dc8e,
        0x379d_5862,
        0x9320_f991,
        0xea7a_90c2,
        0xfb3e_7bce,
        0x5121_ce64,
        0x774f_be32,
        0xa8b6_e37e,
        0xc329_3d46,
        0x48de_5369,
        0x6413_e680,
        0xa2ae_0810,
        0xdd6d_b224,
        0x6985_2dfd,
        0x0907_2166,
        0xb39a_460a,
        0x6445_c0dd,
        0x586c_decf,
        0x1c20_c8ae,
        0x5bbe_f7dd,
        0x1b58_8d40,
        0xccd2_017f,
        0x6bb4_e3bb,
        0xdda2_6a7e,
        0x3a59_ff45,
        0x3e35_0a44,
        0xbcb4_cdd5,
        0x72ea_cea8,
        0xfa64_84bb,
        0x8d66_12ae,
        0xbf3c_6f47,
        0xd29b_e463,
        0x542f_5d9e,
        0xaec2_771b,
        0xf64e_6370,
        0x740e_0d8d,
        0xe75b_1357,
        0xf872_1671,
        0xaf53_7d5d,
        0x4040_cb08,
        0x4eb4_e2cc,
        0x34d2_466a,
        0x0115_af84,
        0xe1b0_0428,
        0x9598_3a1d,
        0x06b8_9fb4,
        0xce6e_a048,
        0x6f3f_3b82,
        0x3520_ab82,
        0x011a_1d4b,
        0x2772_27f8,
        0x6115_60b1,
        0xe793_3fdc,
        0xbb3a_792b,
        0x3445_25bd,
        0xa088_39e1,
        0x51ce_794b,
        0x2f32_c9b7,
        0xa01f_bac9,
        0xe01c_c87e,
        0xbcc7_d1f6,
        0xcf01_11c3,
        0xa1e8_aac7,
        0x1a90_8749,
        0xd44f_bd9a,
        0xd0da_decb,
        0xd50a_da38,
        0x0339_c32a,
        0xc691_3667,
        0x8df9_317c,
        0xe0b1_2b4f,
        0xf79e_59b7,
        0x43f5_bb3a,
        0xf2d5_19ff,
        0x27d9_459c,
        0xbf97_222c,
        0x15e6_fc2a,
        0x0f91_fc71,
        0x9b94_1525,
        0xfae5_9361,
        0xceb6_9ceb,
        0xc2a8_6459,
        0x12ba_a8d1,
        0xb6c1_075e,
        0xe305_6a0c,
        0x10d2_5065,
        0xcb03_a442,
        0xe0ec_6e0e,
        0x1698_db3b,
        0x4c98_a0be,
        0x3278_e964,
        0x9f1f_9532,
        0xe0d3_92df,
        0xd3a0_342b,
        0x8971_f21e,
        0x1b0a_7441,
        0x4ba3_348c,
        0xc5be_7120,
        0xc376_32d8,
        0xdf35_9f8d,
        0x9b99_2f2e,
        0xe60b_6f47,
        0x0fe3_f11d,
        0xe54c_da54,
        0x1eda_d891,
        0xce62_79cf,
        0xcd3e_7e6f,
        0x1618_b166,
        0xfd2c_1d05,
        0x848f_d2c5,
        0xf6fb_2299,
        0xf523_f357,
        0xa632_7623,
        0x93a8_3531,
        0x56cc_cd02,
        0xacf0_8162,
        0x5a75_ebb5,
        0x6e16_3697,
        0x88d2_73cc,
        0xde96_6292,
        0x81b9_49d0,
        0x4c50_901b,
        0x71c6_5614,
        0xe6c6_c7bd,
        0x327a_140a,
        0x45e1_d006,
        0xc3f2_7b9a,
        0xc9aa_53fd,
        0x62a8_0f00,
        0xbb25_bfe2,
        0x35bd_d2f6,
        0x7112_6905,
        0xb204_0222,
        0xb6cb_cf7c,
        0xcd76_9c2b,
        0x5311_3ec0,
        0x1640_e3d3,
        0x38ab_bd60,
        0x2547_adf0,
        0xba38_209c,
        0xf746_ce76,
        0x77af_a1c5,
        0x2075_6060,
        0x85cb_fe4e,
        0x8ae88dd8,
        0x7aaaf9b0,
        0x4cf9aa7e,
        0x1948c25c,
        0x02fb8a8c,
        0x01c36ae4,
        0xd6ebe1f9,
        0x90d4f869,
        0xa65cdea0,
        0x3f09252d,
        0xc208e69f,
        0xb74e6132,
        0xce77e25b,
        0x578fdfe3,
        0x3ac372e6,
    ],
];

/// Errors emitted while compiling or refreshing authentication primitives.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Failed to read a credential or key file from disk.
    #[error("failed to read auth file '{path}': {message}")]
    Io {
        /// File path.
        path: String,
        /// OS error description.
        message: String,
    },
    /// Invalid `.htpasswd` file syntax or unsupported hash format.
    #[error("invalid htpasswd entry at line {line}: {message}")]
    InvalidHtpasswd {
        /// 1-based line number.
        line: usize,
        /// Failure reason.
        message: String,
    },
    /// Invalid JWT configuration.
    #[error("invalid JWT configuration: {0}")]
    InvalidJwtConfig(String),
    /// Invalid PEM or JWK key material.
    #[error("invalid cryptographic key material: {0}")]
    InvalidKeyMaterial(String),
    /// Remote JWKS fetch or JSON parse failure.
    #[error("JWKS refresh failed: {0}")]
    JwksFetch(String),
    /// Invalid HMAC / API key configuration.
    #[error("invalid gateway auth configuration: {0}")]
    InvalidAuthConfig(String),
    /// Blocking task join failure.
    #[error("auth background task failed: {0}")]
    Join(String),
}

/// Authentication mechanism that produced an [`AuthIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    /// HTTP Basic authentication (`auth_basic` / `auth_basic_user_file`).
    Basic,
    /// Bearer JWT authentication (`auth_jwt*`).
    Jwt,
    /// API key authentication (`auth_apikey*`).
    ApiKey,
    /// Request HMAC signature authentication (`auth_hmac*`).
    Hmac,
}

/// Verified caller identity returned on successful authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    /// Scheme that authenticated the request.
    pub scheme: AuthScheme,
    /// Authenticated principal/subject (e.g., Basic username, JWT `sub`, or API key client ID).
    pub subject: Option<String>,
    /// Extracted claims/attributes (e.g., JWT claims mapped for `$jwt_claim_<name>`).
    pub claims: BTreeMap<String, String>,
}

/// Challenge returned when authentication is missing or invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    /// HTTP status code (`401` Unauthorized or `403` Forbidden).
    pub status: u16,
    /// Optional `WWW-Authenticate` response header value.
    pub www_authenticate: Option<String>,
    /// Short non-sensitive diagnostic reason.
    pub reason: String,
}

/// Result of evaluating an authenticator against a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Request passed authentication.
    Authenticated(AuthIdentity),
    /// Request failed authentication and must receive an HTTP error/challenge.
    Challenge(AuthChallenge),
}

// ============================================================================
// HTTP Basic Auth (`HtpasswdVerifier` + sharded SHA-256 memoization cache)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BcryptVersion {
    TwoA,
    TwoB,
    TwoY,
}

#[derive(Debug, Clone)]
enum HtpasswdEntry {
    Apr1 {
        raw: String,
        salt: Vec<u8>,
        expected_hash: String,
    },
    Sha1 {
        raw: String,
        digest: [u8; 20],
    },
    Ssha {
        raw: String,
        digest: [u8; 20],
        salt: Vec<u8>,
    },
    Sha256Crypt {
        raw: String,
        rounds: u32,
        salt: Vec<u8>,
        expected_hash: String,
    },
    Sha512Crypt {
        raw: String,
        rounds: u32,
        salt: Vec<u8>,
        expected_hash: String,
    },
    Bcrypt {
        raw: String,
        version: BcryptVersion,
        cost: u32,
        salt: [u8; 16],
        expected_hash: [u8; 23],
    },
}

impl HtpasswdEntry {
    fn raw_hash(&self) -> &str {
        match self {
            Self::Apr1 { raw, .. }
            | Self::Sha1 { raw, .. }
            | Self::Ssha { raw, .. }
            | Self::Sha256Crypt { raw, .. }
            | Self::Sha512Crypt { raw, .. }
            | Self::Bcrypt { raw, .. } => raw,
        }
    }

    fn verify_password(&self, password: &[u8]) -> bool {
        match self {
            Self::Apr1 {
                salt,
                expected_hash,
                ..
            } => {
                let computed = apr1_md5_crypt_hash(password, salt);
                constant_time_eq_bytes(computed.as_bytes(), expected_hash.as_bytes())
            }
            Self::Sha1 { digest, .. } => {
                let computed: [u8; 20] = Sha1::digest(password).into();
                constant_time_eq_bytes(&computed, digest)
            }
            Self::Ssha { digest, salt, .. } => {
                let mut hasher = Sha1::new();
                hasher.update(password);
                hasher.update(salt);
                let computed: [u8; 20] = hasher.finalize().into();
                constant_time_eq_bytes(&computed, digest)
            }
            Self::Sha256Crypt {
                rounds,
                salt,
                expected_hash,
                ..
            } => {
                let computed = sha256_crypt_hash(password, salt, *rounds);
                constant_time_eq_bytes(computed.as_bytes(), expected_hash.as_bytes())
            }
            Self::Sha512Crypt {
                rounds,
                salt,
                expected_hash,
                ..
            } => {
                let computed = sha512_crypt_hash(password, salt, *rounds);
                constant_time_eq_bytes(computed.as_bytes(), expected_hash.as_bytes())
            }
            Self::Bcrypt {
                version,
                cost,
                salt,
                expected_hash,
                ..
            } => {
                let computed = bcrypt_hash_raw(password, salt, *cost, *version);
                constant_time_eq_bytes(&computed, expected_hash)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CacheEntry {
    key: [u8; 32],
    valid: bool,
}

#[derive(Debug, Default)]
struct CacheShard {
    entries: Vec<CacheEntry>,
    next_evict: usize,
}

impl CacheShard {
    fn lookup(&self, key: &[u8; 32]) -> Option<bool> {
        for entry in &self.entries {
            if bool::from(entry.key.ct_eq(key)) {
                return Some(entry.valid);
            }
        }
        None
    }

    fn insert(&mut self, key: [u8; 32], valid: bool) {
        for entry in &mut self.entries {
            if bool::from(entry.key.ct_eq(&key)) {
                entry.valid = valid;
                return;
            }
        }
        if self.entries.len() < HTPASSWD_CACHE_PER_SHARD {
            self.entries.push(CacheEntry { key, valid });
        } else if let Some(slot) = self.entries.get_mut(self.next_evict) {
            *slot = CacheEntry { key, valid };
            self.next_evict = (self.next_evict + 1) % HTPASSWD_CACHE_PER_SHARD;
        }
    }
}

/// Fixed-capacity sharded SHA-256 `(entry_hash, user, pass) -> bool` verification cache.
#[derive(Debug)]
struct HtpasswdCache {
    shards: Vec<CachePadded<Mutex<CacheShard>>>,
}

impl Default for HtpasswdCache {
    fn default() -> Self {
        let mut shards = Vec::with_capacity(HTPASSWD_CACHE_SHARDS);
        for _ in 0..HTPASSWD_CACHE_SHARDS {
            shards.push(CachePadded::new(Mutex::new(CacheShard::default())));
        }
        Self { shards }
    }
}

impl HtpasswdCache {
    fn key_digest(entry_hash: &str, user: &str, pass: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"nginora-htpasswd-cache-v1\0");
        hasher.update((entry_hash.len() as u64).to_le_bytes());
        hasher.update(entry_hash.as_bytes());
        hasher.update((user.len() as u64).to_le_bytes());
        hasher.update(user.as_bytes());
        hasher.update((pass.len() as u64).to_le_bytes());
        hasher.update(pass.as_bytes());
        hasher.finalize().into()
    }

    fn shard_index(key: &[u8; 32]) -> usize {
        let first = key.first().copied().unwrap_or(0) as usize;
        first % HTPASSWD_CACHE_SHARDS
    }

    fn lookup(&self, key: &[u8; 32]) -> Option<bool> {
        let idx = Self::shard_index(key);
        let shard = self.shards.get(idx)?;
        // Never hold this synchronous lock across any `.await`.
        let guard = shard.lock().ok()?;
        guard.lookup(key)
    }

    fn insert(&self, key: [u8; 32], valid: bool) {
        let idx = Self::shard_index(&key);
        if let Some(shard) = self.shards.get(idx)
            && let Ok(mut guard) = shard.lock()
        {
            guard.insert(key, valid);
        }
    }
}

/// Pre-compiled HTTP Basic authentication verifier (`auth_basic` + `auth_basic_user_file`).
#[derive(Debug, Clone)]
pub struct HtpasswdVerifier {
    realm: String,
    users: Arc<BTreeMap<String, HtpasswdEntry>>,
    cache: Arc<HtpasswdCache>,
    kdf_semaphore: Arc<Semaphore>,
}

impl HtpasswdVerifier {
    /// Parse an `.htpasswd` file payload into an immutable verifier.
    pub fn parse(realm: impl Into<String>, content: &str) -> Result<Self, AuthError> {
        let mut users = BTreeMap::new();
        for (zero_idx, raw_line) in content.lines().enumerate() {
            let line_no = zero_idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((user, hash)) = trimmed.split_once(':') else {
                return Err(AuthError::InvalidHtpasswd {
                    line: line_no,
                    message: "expected 'username:hash'".to_owned(),
                });
            };
            if user.is_empty() || hash.is_empty() {
                return Err(AuthError::InvalidHtpasswd {
                    line: line_no,
                    message: "username and hash must not be empty".to_owned(),
                });
            }
            let entry = parse_htpasswd_hash(hash).map_err(|msg| AuthError::InvalidHtpasswd {
                line: line_no,
                message: msg,
            })?;
            users.insert(user.to_owned(), entry);
        }
        Ok(Self {
            realm: realm.into(),
            users: Arc::new(users),
            cache: Arc::new(HtpasswdCache::default()),
            kdf_semaphore: Arc::new(Semaphore::new(MAX_HTPASSWD_KDF_CONCURRENCY)),
        })
    }

    /// Synchronously read and compile an `.htpasswd` file (for use inside `spawn_blocking`
    /// compilers such as `SnapshotCompiler`).
    pub fn from_file_blocking(
        realm: impl Into<String>,
        path: impl AsRef<Path>,
    ) -> Result<Self, AuthError> {
        let path_ref = path.as_ref();
        let canonical = std::fs::canonicalize(path_ref).map_err(|err| AuthError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        let expected = std::fs::metadata(&canonical).map_err(|err| AuthError::Io {
            path: canonical.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_file_blocking_verified(realm, &canonical, &expected)
    }

    pub(crate) fn from_file_blocking_verified(
        realm: impl Into<String>,
        path: &Path,
        expected: &std::fs::Metadata,
    ) -> Result<Self, AuthError> {
        let path_ref = path;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
        }
        let mut file = options.open(path_ref).map_err(|err| AuthError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        let opened = file.metadata().map_err(|err| AuthError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != expected.dev() || opened.ino() != expected.ino() {
                return Err(AuthError::Io {
                    path: path_ref.display().to_string(),
                    message: "htpasswd file changed after validation".to_owned(),
                });
            }
        }
        #[cfg(not(unix))]
        if opened.len() != expected.len() || opened.modified().ok() != expected.modified().ok() {
            return Err(AuthError::Io {
                path: path_ref.display().to_string(),
                message: "htpasswd file changed after validation".to_owned(),
            });
        }
        if !opened.is_file() || opened.len() > MAX_HTPASSWD_FILE_BYTES as u64 {
            return Err(AuthError::Io {
                path: path_ref.display().to_string(),
                message: "htpasswd file is not regular or exceeds the 1 MiB limit".to_owned(),
            });
        }
        let mut bytes = Vec::with_capacity(opened.len() as usize);
        let mut limited = std::io::Read::take(&mut file, (MAX_HTPASSWD_FILE_BYTES + 1) as u64);
        std::io::Read::read_to_end(&mut limited, &mut bytes).map_err(|err| AuthError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        if bytes.len() > MAX_HTPASSWD_FILE_BYTES {
            return Err(AuthError::Io {
                path: path_ref.display().to_string(),
                message: "htpasswd file exceeds the 1 MiB limit".to_owned(),
            });
        }
        let content = String::from_utf8(bytes).map_err(|err| AuthError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        Self::parse(realm, &content)
    }

    /// Asynchronously read and compile an `.htpasswd` file offloaded via `spawn_blocking`.
    pub async fn from_file(
        realm: impl Into<String>,
        path: impl AsRef<Path>,
    ) -> Result<Self, AuthError> {
        let realm = realm.into();
        let path_buf = path.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || Self::from_file_blocking(realm, path_buf))
            .await
            .map_err(|err| AuthError::Join(err.to_string()))?
    }

    /// Build from [`AuthBasicConfig`] synchronously (intended for `SnapshotCompiler`).
    pub fn from_config_blocking(cfg: &AuthBasicConfig) -> Result<Option<Self>, AuthError> {
        let Some(realm) = cfg.realm.as_deref() else {
            return Ok(None);
        };
        let Some(file) = cfg.user_file.as_deref() else {
            return Err(AuthError::InvalidAuthConfig(
                "auth_basic enabled without auth_basic_user_file".to_owned(),
            ));
        };
        Self::from_file_blocking(realm, file).map(Some)
    }

    /// Configured Basic authentication realm.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Number of loaded user credentials.
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// Verify a `(username, password)` pair synchronously using the memoization cache.
    pub fn verify_sync(&self, username: &str, password: &str) -> bool {
        if password.len() > MAX_HTPASSWD_PASSWORD_BYTES {
            return false;
        }
        let Some(entry) = self.users.get(username) else {
            // Execute dummy KDF work matching loaded entries to prevent user enumeration timing leaks.
            if let Some(rep) = self.users.values().next() {
                let _ = rep.verify_password(password.as_bytes());
            } else {
                let _ = sha256_crypt_hash(password.as_bytes(), b"dummysalt", 5_000);
            }
            return false;
        };
        let cache_key = HtpasswdCache::key_digest(entry.raw_hash(), username, password);
        if let Some(cached) = self.cache.lookup(&cache_key) {
            return cached;
        }
        let ok = entry.verify_password(password.as_bytes());
        self.cache.insert(cache_key, ok);
        ok
    }

    /// Verify a `(username, password)` pair asynchronously without blocking Tokio workers.
    ///
    /// Cache hits resolve inline in nanoseconds; cache misses acquire a bounded KDF permit and
    /// offload KDF verification to `tokio::task::spawn_blocking` (`NGN-AUDIT-017`).
    pub async fn verify(&self, username: &str, password: &str) -> bool {
        if password.len() > MAX_HTPASSWD_PASSWORD_BYTES {
            return false;
        }
        let Some(entry) = self.users.get(username).cloned() else {
            let rep = self.users.values().next().cloned();
            let password_owned = Zeroizing::new(password.as_bytes().to_vec());
            let Ok(_permit) = Arc::clone(&self.kdf_semaphore).acquire_owned().await else {
                return false;
            };
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(e) = rep {
                    let _ = e.verify_password(&password_owned);
                } else {
                    let _ = sha256_crypt_hash(&password_owned, b"dummysalt", 5_000);
                }
            })
            .await;
            return false;
        };
        let cache_key = HtpasswdCache::key_digest(entry.raw_hash(), username, password);
        if let Some(cached) = self.cache.lookup(&cache_key) {
            return cached;
        }

        let Ok(_permit) = Arc::clone(&self.kdf_semaphore).acquire_owned().await else {
            return false;
        };
        let password_owned = Zeroizing::new(password.as_bytes().to_vec());
        let ok = tokio::task::spawn_blocking(move || entry.verify_password(&password_owned))
            .await
            .unwrap_or(false);
        self.cache.insert(cache_key, ok);
        ok
    }

    /// Evaluate an incoming HTTP `Authorization` header value for HTTP Basic authentication.
    pub async fn authenticate_authorization_header(
        &self,
        header_value: Option<&str>,
    ) -> AuthOutcome {
        let challenge = || {
            AuthOutcome::Challenge(AuthChallenge {
                status: 401,
                www_authenticate: Some(format!(
                    "Basic realm=\"{}\"",
                    escape_quoted_string(&self.realm)
                )),
                reason: "basic authentication required".to_owned(),
            })
        };

        let Some(raw) = header_value.map(str::trim) else {
            return challenge();
        };
        let Some((scheme, rest)) = raw.split_once(' ') else {
            return challenge();
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return challenge();
        }
        let encoded = rest.trim();
        let Ok(decoded_bytes) = B64_STD.decode(encoded.as_bytes()) else {
            return challenge();
        };
        let decoded = Zeroizing::new(decoded_bytes);
        let Ok(creds) = std::str::from_utf8(&decoded) else {
            return challenge();
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return challenge();
        };
        if self.verify(user, pass).await {
            AuthOutcome::Authenticated(AuthIdentity {
                scheme: AuthScheme::Basic,
                subject: Some(user.to_owned()),
                claims: BTreeMap::new(),
            })
        } else {
            challenge()
        }
    }
}

fn escape_quoted_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        if ch != '\r' && ch != '\n' {
            out.push(ch);
        }
    }
    out
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn parse_htpasswd_hash(hash: &str) -> Result<HtpasswdEntry, String> {
    if let Some(rest) = hash.strip_prefix("$apr1$") {
        let Some((salt_str, digest_str)) = rest.split_once('$') else {
            return Err("malformed $apr1$ hash: missing digest separator".to_owned());
        };
        if salt_str.is_empty() || salt_str.len() > 8 || digest_str.len() != 22 {
            return Err("malformed $apr1$ hash: invalid salt or digest length".to_owned());
        }
        return Ok(HtpasswdEntry::Apr1 {
            raw: hash.to_owned(),
            salt: salt_str.as_bytes().to_vec(),
            expected_hash: digest_str.to_owned(),
        });
    }

    if let Some(b64) = hash.strip_prefix("{SHA}") {
        let decoded = B64_STD
            .decode(b64.as_bytes())
            .map_err(|_| "invalid base64 in {SHA} hash".to_owned())?;
        let digest: [u8; 20] = decoded
            .try_into()
            .map_err(|_| "{SHA} digest must decode to 20 bytes".to_owned())?;
        return Ok(HtpasswdEntry::Sha1 {
            raw: hash.to_owned(),
            digest,
        });
    }

    if let Some(b64) = hash.strip_prefix("{SSHA}") {
        let decoded = B64_STD
            .decode(b64.as_bytes())
            .map_err(|_| "invalid base64 in {SSHA} hash".to_owned())?;
        let Some((digest_slice, salt_slice)) = decoded.split_at_checked(20) else {
            return Err("{SSHA} payload shorter than 20 bytes".to_owned());
        };
        if salt_slice.is_empty() {
            return Err("{SSHA} payload missing salt".to_owned());
        }
        let digest: [u8; 20] = digest_slice
            .try_into()
            .map_err(|_| "invalid {SSHA} digest length".to_owned())?;
        return Ok(HtpasswdEntry::Ssha {
            raw: hash.to_owned(),
            digest,
            salt: salt_slice.to_vec(),
        });
    }

    if let Some(rest) = hash.strip_prefix("$5$") {
        let (rounds, salt, expected_hash) = parse_sha_crypt_parts(rest, 43)?;
        return Ok(HtpasswdEntry::Sha256Crypt {
            raw: hash.to_owned(),
            rounds,
            salt,
            expected_hash,
        });
    }

    if let Some(rest) = hash.strip_prefix("$6$") {
        let (rounds, salt, expected_hash) = parse_sha_crypt_parts(rest, 86)?;
        return Ok(HtpasswdEntry::Sha512Crypt {
            raw: hash.to_owned(),
            rounds,
            salt,
            expected_hash,
        });
    }

    if let Some((version, rest)) = parse_bcrypt_prefix(hash) {
        let (cost_str, body) = rest
            .split_once('$')
            .ok_or_else(|| "malformed bcrypt hash: missing cost separator".to_owned())?;
        if cost_str.len() != 2 {
            return Err("malformed bcrypt cost".to_owned());
        }
        let cost: u32 = cost_str
            .parse()
            .map_err(|_| "invalid bcrypt cost digits".to_owned())?;
        if !(4..=MAX_BCRYPT_COST).contains(&cost) {
            return Err(format!(
                "bcrypt cost {cost} out of supported range 4..={MAX_BCRYPT_COST}"
            ));
        }
        if body.len() != 53 {
            return Err("malformed bcrypt body length (expected 53 chars)".to_owned());
        }
        let (salt_b64, hash_b64) = body
            .split_at_checked(22)
            .ok_or_else(|| "malformed bcrypt salt".to_owned())?;
        let salt_bytes = bcrypt_decode_base64(salt_b64.as_bytes(), 16)?;
        let hash_bytes = bcrypt_decode_base64(hash_b64.as_bytes(), 23)?;
        let salt: [u8; 16] = salt_bytes
            .try_into()
            .map_err(|_| "invalid bcrypt salt length".to_owned())?;
        let expected_hash: [u8; 23] = hash_bytes
            .try_into()
            .map_err(|_| "invalid bcrypt digest length".to_owned())?;
        return Ok(HtpasswdEntry::Bcrypt {
            raw: hash.to_owned(),
            version,
            cost,
            salt,
            expected_hash,
        });
    }

    Err("unsupported htpasswd hash format".to_owned())
}

fn parse_sha_crypt_parts(
    rest: &str,
    expected_len: usize,
) -> Result<(u32, Vec<u8>, String), String> {
    let mut rounds: u32 = 5_000;
    let after_rounds = if let Some(after_prefix) = rest.strip_prefix("rounds=") {
        let Some((rounds_str, tail)) = after_prefix.split_once('$') else {
            return Err("malformed SHA-crypt rounds specifier".to_owned());
        };
        let parsed: u32 = rounds_str
            .parse()
            .map_err(|_| "invalid SHA-crypt rounds integer".to_owned())?;
        if parsed > MAX_SHA_CRYPT_ROUNDS {
            return Err(format!(
                "SHA-crypt rounds {parsed} exceeds maximum {MAX_SHA_CRYPT_ROUNDS}"
            ));
        }
        rounds = parsed.max(1_000);
        tail
    } else {
        rest
    };

    let Some((salt_str, digest_str)) = after_rounds.split_once('$') else {
        return Err("malformed SHA-crypt hash: missing digest separator".to_owned());
    };
    if salt_str.len() > 16 || digest_str.len() != expected_len {
        return Err("malformed SHA-crypt salt or digest length".to_owned());
    }
    Ok((rounds, salt_str.as_bytes().to_vec(), digest_str.to_owned()))
}

fn parse_bcrypt_prefix(hash: &str) -> Option<(BcryptVersion, &str)> {
    if let Some(rest) = hash.strip_prefix("$2a$") {
        Some((BcryptVersion::TwoA, rest))
    } else if let Some(rest) = hash.strip_prefix("$2b$") {
        Some((BcryptVersion::TwoB, rest))
    } else if let Some(rest) = hash.strip_prefix("$2y$") {
        Some((BcryptVersion::TwoY, rest))
    } else {
        None
    }
}

fn crypt_to64_push(out: &mut String, mut val: u32, count: usize) {
    for _ in 0..count {
        let idx = (val & 0x3f) as usize;
        if let Some(&ch) = CRYPT_ITOA64.get(idx) {
            out.push(ch as char);
        }
        val >>= 6;
    }
}

/// Apache MD5-crypt (`$apr1$`) implementation matching `apr_md5_encode`.
fn apr1_md5_crypt_hash(password: &[u8], salt: &[u8]) -> String {
    let salt = if salt.len() > 8 {
        salt.get(..8).unwrap_or(salt)
    } else {
        salt
    };

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$apr1$");
    ctx.update(salt);

    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt_digest: [u8; 16] = alt.finalize().into();

    let mut rem = password.len();
    while rem > 0 {
        let take = rem.min(16);
        if let Some(slice) = alt_digest.get(..take) {
            ctx.update(slice);
        }
        rem -= take;
    }

    let mut bit = password.len();
    while bit != 0 {
        if (bit & 1) != 0 {
            ctx.update([0u8]);
        } else if let Some(&first) = password.first() {
            ctx.update([first]);
        }
        bit >>= 1;
    }

    let mut final_digest: [u8; 16] = ctx.finalize().into();

    for round in 0..1000u32 {
        let mut rctx = Md5::new();
        if (round & 1) != 0 {
            rctx.update(password);
        } else {
            rctx.update(final_digest);
        }
        if round % 3 != 0 {
            rctx.update(salt);
        }
        if round % 7 != 0 {
            rctx.update(password);
        }
        if (round & 1) != 0 {
            rctx.update(final_digest);
        } else {
            rctx.update(password);
        }
        final_digest = rctx.finalize().into();
    }

    let b = |idx: usize| -> u32 { u32::from(final_digest.get(idx).copied().unwrap_or(0)) };
    let mut out = String::with_capacity(22);
    crypt_to64_push(&mut out, (b(0) << 16) | (b(6) << 8) | b(12), 4);
    crypt_to64_push(&mut out, (b(1) << 16) | (b(7) << 8) | b(13), 4);
    crypt_to64_push(&mut out, (b(2) << 16) | (b(8) << 8) | b(14), 4);
    crypt_to64_push(&mut out, (b(3) << 16) | (b(9) << 8) | b(15), 4);
    crypt_to64_push(&mut out, (b(4) << 16) | (b(10) << 8) | b(5), 4);
    crypt_to64_push(&mut out, b(11), 2);
    out
}

fn sha_crypt_repeat_sequence(digest: &[u8], target_len: usize) -> Vec<u8> {
    let mut seq = Vec::with_capacity(target_len);
    if digest.is_empty() {
        return seq;
    }
    let mut rem = target_len;
    while rem > 0 {
        let take = rem.min(digest.len());
        if let Some(chunk) = digest.get(..take) {
            seq.extend_from_slice(chunk);
        }
        rem -= take;
    }
    seq
}

fn sha_crypt_core<D: Sha2Digest + Default>(password: &[u8], salt: &[u8], rounds: u32) -> Vec<u8> {
    let salt = if salt.len() > 16 {
        salt.get(..16).unwrap_or(salt)
    } else {
        salt
    };

    let mut alt = D::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt_digest = alt.finalize();

    let mut ctx = D::new();
    ctx.update(password);
    ctx.update(salt);

    let mut rem = password.len();
    while rem > 0 {
        let take = rem.min(alt_digest.len());
        if let Some(chunk) = alt_digest.as_slice().get(..take) {
            ctx.update(chunk);
        }
        rem -= take;
    }

    let mut cnt = password.len();
    while cnt > 0 {
        if (cnt & 1) != 0 {
            ctx.update(alt_digest.as_slice());
        } else {
            ctx.update(password);
        }
        cnt >>= 1;
    }

    let mut digest_a = ctx.finalize().to_vec();

    let mut dp_ctx = D::new();
    for _ in 0..password.len() {
        dp_ctx.update(password);
    }
    let dp_digest = dp_ctx.finalize();
    let p_bytes = sha_crypt_repeat_sequence(dp_digest.as_slice(), password.len());

    let mut ds_ctx = D::new();
    let s_iters = 16usize.saturating_add(usize::from(digest_a.first().copied().unwrap_or(0)));
    for _ in 0..s_iters {
        ds_ctx.update(salt);
    }
    let ds_digest = ds_ctx.finalize();
    let s_bytes = sha_crypt_repeat_sequence(ds_digest.as_slice(), salt.len());

    for round in 0..rounds {
        let mut rctx = D::new();
        if (round & 1) != 0 {
            rctx.update(&p_bytes);
        } else {
            rctx.update(&digest_a);
        }
        if round % 3 != 0 {
            rctx.update(&s_bytes);
        }
        if round % 7 != 0 {
            rctx.update(&p_bytes);
        }
        if (round & 1) != 0 {
            rctx.update(&digest_a);
        } else {
            rctx.update(&p_bytes);
        }
        digest_a = rctx.finalize().to_vec();
    }

    digest_a
}

/// Ulrich Drepper SHA-256-crypt (`$5$`) encoding.
fn sha256_crypt_hash(password: &[u8], salt: &[u8], rounds: u32) -> String {
    let digest = sha_crypt_core::<Sha256>(password, salt, rounds);
    let b = |idx: usize| -> u32 { u32::from(digest.get(idx).copied().unwrap_or(0)) };
    let mut out = String::with_capacity(43);
    let triplets: [(usize, usize, usize); 10] = [
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    for (i0, i1, i2) in triplets {
        crypt_to64_push(&mut out, (b(i0) << 16) | (b(i1) << 8) | b(i2), 4);
    }
    crypt_to64_push(&mut out, (b(31) << 8) | b(30), 3);
    out
}

/// Ulrich Drepper SHA-512-crypt (`$6$`) encoding.
fn sha512_crypt_hash(password: &[u8], salt: &[u8], rounds: u32) -> String {
    let digest = sha_crypt_core::<Sha512>(password, salt, rounds);
    let b = |idx: usize| -> u32 { u32::from(digest.get(idx).copied().unwrap_or(0)) };
    let mut out = String::with_capacity(86);
    let triplets: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for (i0, i1, i2) in triplets {
        crypt_to64_push(&mut out, (b(i0) << 16) | (b(i1) << 8) | b(i2), 4);
    }
    crypt_to64_push(&mut out, b(63), 2);
    out
}

fn bcrypt_decode_char(byte: u8) -> Result<u8, String> {
    BCRYPT_ITOA64
        .iter()
        .position(|&c| c == byte)
        .and_then(|pos| u8::try_from(pos).ok())
        .ok_or_else(|| "invalid character in bcrypt base64 payload".to_owned())
}

fn bcrypt_decode_base64(input: &[u8], expected_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(expected_bytes);
    let mut idx = 0usize;
    while out.len() < expected_bytes {
        let c1 = bcrypt_decode_char(
            *input
                .get(idx)
                .ok_or_else(|| "truncated bcrypt base64".to_owned())?,
        )?;
        let c2 = bcrypt_decode_char(
            *input
                .get(idx + 1)
                .ok_or_else(|| "truncated bcrypt base64".to_owned())?,
        )?;
        out.push((c1 << 2) | ((c2 & 0x30) >> 4));
        if out.len() >= expected_bytes {
            break;
        }
        let c3 = bcrypt_decode_char(
            *input
                .get(idx + 2)
                .ok_or_else(|| "truncated bcrypt base64".to_owned())?,
        )?;
        out.push(((c2 & 0x0f) << 4) | ((c3 & 0x3c) >> 2));
        if out.len() >= expected_bytes {
            break;
        }
        let c4 = bcrypt_decode_char(
            *input
                .get(idx + 3)
                .ok_or_else(|| "truncated bcrypt base64".to_owned())?,
        )?;
        out.push(((c3 & 0x03) << 6) | c4);
        idx += 4;
    }
    Ok(out)
}

fn be_u32_at(bytes: &[u8], offset: usize) -> u32 {
    let b0 = bytes.get(offset).copied().unwrap_or(0);
    let b1 = bytes.get(offset + 1).copied().unwrap_or(0);
    let b2 = bytes.get(offset + 2).copied().unwrap_or(0);
    let b3 = bytes.get(offset + 3).copied().unwrap_or(0);
    u32::from_be_bytes([b0, b1, b2, b3])
}

#[derive(Clone)]
struct EksBlowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl EksBlowfish {
    fn new() -> Self {
        Self {
            p: BLOWFISH_P_INIT,
            s: BLOWFISH_S_INIT,
        }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = ((x >> 24) & 0xff) as usize;
        let b = ((x >> 16) & 0xff) as usize;
        let c = ((x >> 8) & 0xff) as usize;
        let d = (x & 0xff) as usize;
        let s0 = self
            .s
            .first()
            .and_then(|box0| box0.get(a))
            .copied()
            .unwrap_or(0);
        let s1 = self
            .s
            .get(1)
            .and_then(|box1| box1.get(b))
            .copied()
            .unwrap_or(0);
        let s2 = self
            .s
            .get(2)
            .and_then(|box2| box2.get(c))
            .copied()
            .unwrap_or(0);
        let s3 = self
            .s
            .get(3)
            .and_then(|box3| box3.get(d))
            .copied()
            .unwrap_or(0);
        ((s0.wrapping_add(s1)) ^ s2).wrapping_add(s3)
    }

    #[inline]
    fn encrypt(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for round in 0..16usize {
            let p_round = self.p.get(round).copied().unwrap_or(0);
            l ^= p_round;
            r ^= self.f(l);
            core::mem::swap(&mut l, &mut r);
        }
        core::mem::swap(&mut l, &mut r);
        let p16 = self.p.get(16).copied().unwrap_or(0);
        let p17 = self.p.get(17).copied().unwrap_or(0);
        r ^= p16;
        l ^= p17;
        (l, r)
    }

    fn expand_key(&mut self, salt: &[u8; 16], key: &[u8]) {
        if key.is_empty() {
            return;
        }
        let mut key_pos = 0usize;
        for p_slot in &mut self.p {
            let mut word = 0u32;
            for _ in 0..4 {
                let byte = key.get(key_pos).copied().unwrap_or(0);
                word = (word << 8) | u32::from(byte);
                key_pos = (key_pos + 1) % key.len();
            }
            *p_slot ^= word;
        }

        let salt_words = [
            be_u32_at(salt, 0),
            be_u32_at(salt, 4),
            be_u32_at(salt, 8),
            be_u32_at(salt, 12),
        ];

        let mut l = 0u32;
        let mut r = 0u32;
        let mut s_word_idx = 0usize;
        for pair in 0..9usize {
            let w0 = salt_words.get(s_word_idx % 4).copied().unwrap_or(0);
            let w1 = salt_words.get((s_word_idx + 1) % 4).copied().unwrap_or(0);
            s_word_idx = (s_word_idx + 2) % 4;
            (l, r) = self.encrypt(l ^ w0, r ^ w1);
            if let Some(p0) = self.p.get_mut(pair * 2) {
                *p0 = l;
            }
            if let Some(p1) = self.p.get_mut(pair * 2 + 1) {
                *p1 = r;
            }
        }

        for box_idx in 0..4usize {
            for pair in 0..128usize {
                let w0 = salt_words.get(s_word_idx % 4).copied().unwrap_or(0);
                let w1 = salt_words.get((s_word_idx + 1) % 4).copied().unwrap_or(0);
                s_word_idx = (s_word_idx + 2) % 4;
                (l, r) = self.encrypt(l ^ w0, r ^ w1);
                if let Some(sbox) = self.s.get_mut(box_idx) {
                    if let Some(s0) = sbox.get_mut(pair * 2) {
                        *s0 = l;
                    }
                    if let Some(s1) = sbox.get_mut(pair * 2 + 1) {
                        *s1 = r;
                    }
                }
            }
        }
    }

    fn expand_key_no_salt(&mut self, key: &[u8]) {
        if key.is_empty() {
            return;
        }
        let mut key_pos = 0usize;
        for p_slot in &mut self.p {
            let mut word = 0u32;
            for _ in 0..4 {
                let byte = key.get(key_pos).copied().unwrap_or(0);
                word = (word << 8) | u32::from(byte);
                key_pos = (key_pos + 1) % key.len();
            }
            *p_slot ^= word;
        }

        let mut l = 0u32;
        let mut r = 0u32;
        for pair in 0..9usize {
            (l, r) = self.encrypt(l, r);
            if let Some(p0) = self.p.get_mut(pair * 2) {
                *p0 = l;
            }
            if let Some(p1) = self.p.get_mut(pair * 2 + 1) {
                *p1 = r;
            }
        }

        for box_idx in 0..4usize {
            for pair in 0..128usize {
                (l, r) = self.encrypt(l, r);
                if let Some(sbox) = self.s.get_mut(box_idx) {
                    if let Some(s0) = sbox.get_mut(pair * 2) {
                        *s0 = l;
                    }
                    if let Some(s1) = sbox.get_mut(pair * 2 + 1) {
                        *s1 = r;
                    }
                }
            }
        }
    }
}

fn prepare_bcrypt_key(password: &[u8], _version: BcryptVersion) -> Zeroizing<Vec<u8>> {
    // OpenBSD `$2a$`/`$2b$`/`$2y$` truncate keys at 72 bytes; shorter keys include trailing NUL.
    let mut key = Zeroizing::new(Vec::with_capacity(password.len().min(72) + 1));
    if password.len() >= 72 {
        if let Some(head) = password.get(..72) {
            key.extend_from_slice(head);
        }
    } else {
        key.extend_from_slice(password);
        key.push(0);
    }
    key
}

fn bcrypt_hash_raw(
    password: &[u8],
    salt: &[u8; 16],
    cost: u32,
    version: BcryptVersion,
) -> [u8; 23] {
    let key = prepare_bcrypt_key(password, version);
    let mut state = EksBlowfish::new();
    state.expand_key(salt, &key);

    let rounds = 1u64.checked_shl(cost).unwrap_or(1u64 << MAX_BCRYPT_COST);
    for _ in 0..rounds {
        state.expand_key_no_salt(&key);
        state.expand_key_no_salt(salt);
    }

    // Encrypt "OrpheanBeholderScryDoubt" (3x 64-bit big-endian blocks) 64 times.
    let mut ctext: [u32; 6] = [
        0x4f72_7068,
        0x6561_6e42,
        0x6568_6f6c,
        0x6465_7253,
        0x6372_7944,
        0x6f75_6274,
    ];
    for _ in 0..64 {
        for pair in 0..3usize {
            let l = ctext.get(pair * 2).copied().unwrap_or(0);
            let r = ctext.get(pair * 2 + 1).copied().unwrap_or(0);
            let (nl, nr) = state.encrypt(l, r);
            if let Some(s0) = ctext.get_mut(pair * 2) {
                *s0 = nl;
            }
            if let Some(s1) = ctext.get_mut(pair * 2 + 1) {
                *s1 = nr;
            }
        }
    }

    let mut out = [0u8; 23];
    for (idx, word) in ctext.iter().enumerate() {
        let bytes = word.to_be_bytes();
        for (b_off, &byte) in bytes.iter().enumerate() {
            let pos = idx * 4 + b_off;
            if let Some(slot) = out.get_mut(pos) {
                *slot = byte;
            }
        }
    }
    out
}

// ============================================================================
// Native API Gateway Auth: JWT, API Key, HMAC
// ============================================================================

/// Supported JWT signature verification algorithms (`auth_jwt_alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// HMAC with SHA-256.
    Hs256,
    /// HMAC with SHA-384.
    Hs384,
    /// HMAC with SHA-512.
    Hs512,
    /// RSA PKCS#1 v1.5 with SHA-256.
    Rs256,
    /// RSA PKCS#1 v1.5 with SHA-384.
    Rs384,
    /// RSA PKCS#1 v1.5 with SHA-512.
    Rs512,
    /// ECDSA P-256 with SHA-256.
    Es256,
    /// ECDSA P-384 with SHA-384.
    Es384,
    /// Ed25519 (`EdDSA`).
    EdDsa,
}

impl JwtAlgorithm {
    /// Parse an algorithm token from `auth_jwt_alg` or JWS header `alg`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "HS256" => Some(Self::Hs256),
            "HS384" => Some(Self::Hs384),
            "HS512" => Some(Self::Hs512),
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcCurve {
    P256,
    P384,
}

#[derive(Clone)]
enum JwtKeyKind {
    Hmac(Zeroizing<Vec<u8>>),
    RsaPublic {
        #[cfg(feature = "tls-openssl")]
        spki_der: Vec<u8>,
        #[cfg(not(feature = "tls-openssl"))]
        rsa_pk_der: Vec<u8>,
    },
    EcPublic {
        #[cfg(feature = "tls-openssl")]
        spki_der: Vec<u8>,
        #[cfg(not(feature = "tls-openssl"))]
        uncompressed_point: Vec<u8>,
        curve: EcCurve,
    },
    Ed25519Public {
        #[cfg(feature = "tls-openssl")]
        spki_der: Vec<u8>,
        #[cfg(not(feature = "tls-openssl"))]
        raw_pub: [u8; 32],
    },
}

impl core::fmt::Debug for JwtKeyKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Hmac(_) => f.write_str("Hmac([REDACTED])"),
            Self::RsaPublic { .. } => f.write_str("RsaPublic(..)"),
            Self::EcPublic { curve, .. } => f.debug_tuple("EcPublic").field(curve).finish(),
            Self::Ed25519Public { .. } => f.write_str("Ed25519Public(..)"),
        }
    }
}

#[derive(Debug, Clone)]
struct JwtKeyEntry {
    kid: Option<String>,
    alg_hint: Option<JwtAlgorithm>,
    from_jwks: bool,
    kind: JwtKeyKind,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwkSetPayload {
    keys: Vec<JwkPayload>,
}

#[derive(Debug, Deserialize)]
struct JwkPayload {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    k: Option<String>,
}

/// Native JWT Bearer authenticator (`auth_jwt*`) with HMAC/RSA/ECDSA/EdDSA verification,
/// claims validation (`exp`, `nbf`, `iss`, `aud`), and lock-free `ArcSwap` JWKS caching.
#[derive(Debug, Clone)]
pub struct JwtAuthenticator {
    realm: String,
    required_alg: Option<JwtAlgorithm>,
    expected_iss: Option<String>,
    expected_aud: Option<String>,
    clock_skew_secs: u64,
    require_exp: bool,
    static_keys: Arc<Vec<JwtKeyEntry>>,
    jwks_keys: Arc<ArcSwap<Vec<JwtKeyEntry>>>,
    jwks_uri: Option<String>,
    last_jwks_refresh: Arc<Mutex<Option<Instant>>>,
}

#[derive(Debug, Clone)]
struct ParsedJwksUri {
    host: String,
    port: u16,
    is_literal_loopback: bool,
}

fn parse_and_validate_jwks_uri(raw: &str) -> Result<ParsedJwksUri, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() != raw.len()
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(AuthError::InvalidJwtConfig(format!(
            "invalid auth_jwt_jwks_uri '{raw}'"
        )));
    }
    let (is_http, after_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(AuthError::InvalidJwtConfig(format!(
            "auth_jwt_jwks_uri '{raw}' must use https://"
        )));
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(AuthError::InvalidJwtConfig(format!(
            "invalid authority in auth_jwt_jwks_uri '{raw}'"
        )));
    }
    let default_port = if is_http { 80_u16 } else { 443_u16 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_str, port_part)) = after_open.split_once(']') else {
            return Err(AuthError::InvalidJwtConfig(format!(
                "invalid IPv6 bracket in auth_jwt_jwks_uri '{raw}'"
            )));
        };
        let port = if let Some(p_str) = port_part.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                AuthError::InvalidJwtConfig(format!("invalid port in auth_jwt_jwks_uri '{raw}'"))
            })?
        } else if port_part.is_empty() {
            default_port
        } else {
            return Err(AuthError::InvalidJwtConfig(format!(
                "malformed authority in auth_jwt_jwks_uri '{raw}'"
            )));
        };
        (v6_str.to_owned(), port)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| {
            AuthError::InvalidJwtConfig(format!("invalid port in auth_jwt_jwks_uri '{raw}'"))
        })?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    if host.is_empty() {
        return Err(AuthError::InvalidJwtConfig(
            "auth_jwt_jwks_uri missing host".to_owned(),
        ));
    }

    let is_literal_loopback = if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => v4 == std::net::Ipv4Addr::LOCALHOST,
            IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
        }
    } else {
        host.eq_ignore_ascii_case("localhost")
    };

    if is_http && !is_literal_loopback {
        return Err(AuthError::InvalidJwtConfig(format!(
            "plaintext http:// auth_jwt_jwks_uri '{raw}' is forbidden for non-loopback targets"
        )));
    }

    Ok(ParsedJwksUri {
        host,
        port,
        is_literal_loopback,
    })
}

impl JwtAuthenticator {
    /// Build a [`JwtAuthenticator`] from [`AuthJwtConfig`], loading any `auth_jwt_key_file`
    /// synchronously (for use inside `SnapshotCompiler`'s `spawn_blocking` context).
    pub fn from_config_blocking(cfg: &AuthJwtConfig) -> Result<Option<Self>, AuthError> {
        let Some(realm) = cfg.realm.as_deref() else {
            return Ok(None);
        };

        let required_alg = match cfg.alg.as_deref() {
            Some(raw) => Some(JwtAlgorithm::parse(raw).ok_or_else(|| {
                AuthError::InvalidJwtConfig(format!("unsupported auth_jwt_alg '{raw}'"))
            })?),
            None => None,
        };

        let allow_oct = matches!(
            required_alg,
            Some(JwtAlgorithm::Hs256 | JwtAlgorithm::Hs384 | JwtAlgorithm::Hs512)
        );

        let mut static_keys = Vec::new();
        if let Some(secret) = &cfg.secret {
            let secret_bytes = secret.expose().as_bytes();
            if secret_bytes.is_empty() {
                return Err(AuthError::InvalidJwtConfig(
                    "auth_jwt_secret must not be empty".to_owned(),
                ));
            }
            static_keys.push(JwtKeyEntry {
                kid: None,
                alg_hint: None,
                from_jwks: false,
                kind: JwtKeyKind::Hmac(Zeroizing::new(secret_bytes.to_vec())),
            });
        }
        if let Some(key_file) = &cfg.key_file {
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
            }
            let file = options.open(key_file).map_err(|err| AuthError::Io {
                path: key_file.clone(),
                message: err.to_string(),
            })?;
            let metadata = file.metadata().map_err(|err| AuthError::Io {
                path: key_file.clone(),
                message: err.to_string(),
            })?;
            if !metadata.is_file() || metadata.len() > MAX_JWT_KEY_FILE_BYTES as u64 {
                return Err(AuthError::Io {
                    path: key_file.clone(),
                    message: format!(
                        "JWT key file must be a regular file no larger than {MAX_JWT_KEY_FILE_BYTES} bytes"
                    ),
                });
            }
            let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
            file.take((MAX_JWT_KEY_FILE_BYTES as u64).saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|err| AuthError::Io {
                    path: key_file.clone(),
                    message: err.to_string(),
                })?;
            if bytes.len() > MAX_JWT_KEY_FILE_BYTES {
                return Err(AuthError::Io {
                    path: key_file.clone(),
                    message: format!("JWT key file exceeds {MAX_JWT_KEY_FILE_BYTES} bytes"),
                });
            }
            let content = String::from_utf8(bytes).map_err(|err| AuthError::Io {
                path: key_file.clone(),
                message: format!("JWT key file is not valid UTF-8: {err}"),
            })?;
            let mut loaded =
                parse_key_material_with_policy(&content, allow_oct || required_alg.is_none())?;
            static_keys.append(&mut loaded);
        }

        if static_keys.is_empty() && cfg.jwks_uri.is_none() {
            return Err(AuthError::InvalidJwtConfig(
                "auth_jwt requires auth_jwt_secret, auth_jwt_key_file, or auth_jwt_jwks_uri"
                    .to_owned(),
            ));
        }

        if let Some(ref uri) = cfg.jwks_uri {
            let _ = parse_and_validate_jwks_uri(uri)?;
        }

        Ok(Some(Self {
            realm: realm.to_owned(),
            required_alg,
            expected_iss: cfg.iss.clone(),
            expected_aud: cfg.aud.clone(),
            clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            require_exp: true,
            static_keys: Arc::new(static_keys),
            jwks_keys: Arc::new(ArcSwap::from_pointee(Vec::new())),
            jwks_uri: cfg.jwks_uri.clone(),
            last_jwks_refresh: Arc::new(Mutex::new(None)),
        }))
    }

    /// Build a [`JwtAuthenticator`] asynchronously, loading `auth_jwt_key_file` via
    /// `tokio::task::spawn_blocking`.
    pub async fn from_config(cfg: &AuthJwtConfig) -> Result<Option<Self>, AuthError> {
        let cfg_cloned = cfg.clone();
        tokio::task::spawn_blocking(move || Self::from_config_blocking(&cfg_cloned))
            .await
            .map_err(|err| AuthError::Join(err.to_string()))?
    }

    /// Override clock skew tolerance used when checking `exp` and `nbf`.
    pub fn with_clock_skew(mut self, skew: Duration) -> Self {
        self.clock_skew_secs = skew.as_secs();
        self
    }

    /// Configure whether JWT tokens without an `exp` claim are rejected (`true` by default).
    pub fn with_require_exp(mut self, require_exp: bool) -> Self {
        self.require_exp = require_exp;
        self
    }

    fn allows_remote_oct(&self) -> bool {
        matches!(
            self.required_alg,
            Some(JwtAlgorithm::Hs256 | JwtAlgorithm::Hs384 | JwtAlgorithm::Hs512)
        )
    }

    /// Replace the cached JWKS keyset directly from a JWKS JSON document.
    pub fn set_jwks_json(&self, jwks_json: &str) -> Result<usize, AuthError> {
        let parsed = parse_jwks_json_with_policy(jwks_json, self.allows_remote_oct())?;
        let count = parsed.len();
        self.jwks_keys.store(Arc::new(parsed));
        Ok(count)
    }

    /// Number of currently cached JWKS keys.
    pub fn jwks_key_count(&self) -> usize {
        self.jwks_keys.load().len()
    }

    /// Refreshes JWKS at most once every 5 seconds (`NGN-AUDIT-015`).
    pub async fn refresh_jwks_if_due(&self) -> Result<(), AuthError> {
        {
            let Ok(mut guard) = self.last_jwks_refresh.lock() else {
                return Err(AuthError::JwksFetch(
                    "JWKS refresh state lock poisoned".to_owned(),
                ));
            };
            if guard.is_some_and(|t| t.elapsed() < JWKS_REFRESH_COOLDOWN) {
                return Ok(());
            }
            *guard = Some(Instant::now());
        }
        self.refresh_jwks().await.map(|_| ())
    }

    /// Fetch the configured `auth_jwt_jwks_uri` and atomically swap the cached JWKS keyset.
    pub async fn refresh_jwks(&self) -> Result<usize, AuthError> {
        let Some(uri) = self.jwks_uri.as_deref() else {
            return Err(AuthError::JwksFetch(
                "auth_jwt_jwks_uri is not configured".to_owned(),
            ));
        };
        let parsed = parse_and_validate_jwks_uri(uri)?;
        let mut client_builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();

        if !parsed.is_literal_loopback {
            let deny_cidrs = default_upstream_deny_cidrs();
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
                    .await
                    .map_err(|e| AuthError::JwksFetch(format!("JWKS DNS lookup failed: {e}")))?
                    .collect();
            let Some(&first_sa) = resolved.first() else {
                return Err(AuthError::JwksFetch(format!(
                    "JWKS host '{}' resolved to no addresses",
                    parsed.host
                )));
            };
            for sa in &resolved {
                check_ssrf_cidrs(&parsed.host, canonicalize_ssrf_ip(sa.ip()), &deny_cidrs)
                    .map_err(|e| AuthError::JwksFetch(format!("JWKS SSRF blocked: {e}")))?;
            }
            client_builder = client_builder.resolve(&parsed.host, first_sa);
        }

        let http_client = client_builder
            .build()
            .map_err(|err| AuthError::JwksFetch(err.to_string()))?;

        let mut resp = http_client
            .get(uri)
            .send()
            .await
            .map_err(|err| AuthError::JwksFetch(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(AuthError::JwksFetch(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_JWKS_BODY_BYTES as u64)
        {
            return Err(AuthError::JwksFetch(
                "JWKS response Content-Length exceeded 1 MiB limit".to_owned(),
            ));
        }

        let mut raw_body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| AuthError::JwksFetch(err.to_string()))?
        {
            if raw_body.len().saturating_add(chunk.len()) > MAX_JWKS_BODY_BYTES {
                return Err(AuthError::JwksFetch(
                    "JWKS response body exceeded 1 MiB limit".to_owned(),
                ));
            }
            raw_body.extend_from_slice(&chunk);
        }

        let body = std::str::from_utf8(&raw_body)
            .map_err(|_| AuthError::JwksFetch("JWKS response is not valid UTF-8".to_owned()))?;
        self.set_jwks_json(body)
    }

    /// Spawn a background Tokio task that refreshes JWKS periodically until `shutdown` fires.
    pub fn spawn_jwks_refresh_loop(
        &self,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(err) = this.refresh_jwks().await {
                            tracing::warn!(error = %err, "background JWKS refresh failed");
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Evaluate an HTTP `Authorization: Bearer <token>` header against current wall-clock time.
    pub fn authenticate_authorization_header(&self, header_value: Option<&str>) -> AuthOutcome {
        let Some(raw) = header_value.map(str::trim) else {
            return self.challenge("missing bearer token");
        };
        let Some((scheme, token)) = raw.split_once(' ') else {
            return self.challenge("malformed Authorization header");
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return self.challenge("Bearer authentication required");
        }
        self.verify_token(token.trim())
    }

    /// Verify a compact JWS (`header.payload.signature`) against current wall-clock time.
    pub fn verify_token(&self, token: &str) -> AuthOutcome {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        self.verify_token_at(token, now)
    }

    /// Verify a compact JWS (`header.payload.signature`) at an explicit Unix epoch timestamp.
    pub fn verify_token_at(&self, token: &str, now_unix_secs: i64) -> AuthOutcome {
        let mut parts = token.split('.');
        let Some(hdr_b64) = parts.next() else {
            return self.challenge("invalid JWT format");
        };
        let Some(claims_b64) = parts.next() else {
            return self.challenge("invalid JWT format");
        };
        let Some(sig_b64) = parts.next() else {
            return self.challenge("invalid JWT format");
        };
        if parts.next().is_some()
            || hdr_b64.is_empty()
            || claims_b64.is_empty()
            || sig_b64.is_empty()
        {
            return self.challenge("invalid JWT format");
        }

        let Ok(hdr_bytes) = B64_URL_NO_PAD.decode(hdr_b64.as_bytes()) else {
            return self.challenge("invalid JWT header encoding");
        };
        let Ok(header) = serde_json::from_slice::<JwtHeader>(&hdr_bytes) else {
            return self.challenge("invalid JWT header JSON");
        };

        let Some(alg) = JwtAlgorithm::parse(&header.alg) else {
            return self.challenge("unsupported or disallowed JWT alg");
        };
        if let Some(required) = self.required_alg
            && alg != required
        {
            return self.challenge("JWT algorithm mismatch");
        }

        let Ok(sig_bytes) = B64_URL_NO_PAD.decode(sig_b64.as_bytes()) else {
            return self.challenge("invalid JWT signature encoding");
        };

        let signing_input_len = hdr_b64.len() + 1 + claims_b64.len();
        let mut signing_input = Vec::with_capacity(signing_input_len);
        signing_input.extend_from_slice(hdr_b64.as_bytes());
        signing_input.push(b'.');
        signing_input.extend_from_slice(claims_b64.as_bytes());

        let jwks_guard = self.jwks_keys.load_full();
        if !self.verify_with_candidate_keys(
            alg,
            header.kid.as_deref(),
            &signing_input,
            &sig_bytes,
            &jwks_guard,
        ) {
            return self.challenge("JWT signature verification failed");
        }

        let Ok(claims_bytes) = B64_URL_NO_PAD.decode(claims_b64.as_bytes()) else {
            return self.challenge("invalid JWT claims encoding");
        };
        let Ok(serde_json::Value::Object(claims_obj)) =
            serde_json::from_slice::<serde_json::Value>(&claims_bytes)
        else {
            return self.challenge("JWT payload must be a JSON object");
        };

        if let Err(reason) = self.validate_registered_claims(&claims_obj, now_unix_secs) {
            return self.challenge(reason);
        }

        let mut extracted = BTreeMap::new();
        for (k, v) in &claims_obj {
            if let Some(rendered) = render_claim_value(v) {
                extracted.insert(k.clone(), rendered);
            }
        }
        let subject = extracted.get("sub").cloned();

        AuthOutcome::Authenticated(AuthIdentity {
            scheme: AuthScheme::Jwt,
            subject,
            claims: extracted,
        })
    }

    fn verify_with_candidate_keys(
        &self,
        alg: JwtAlgorithm,
        kid: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
        jwks_keys: &[JwtKeyEntry],
    ) -> bool {
        let any_key_has_kid = self
            .static_keys
            .iter()
            .chain(jwks_keys.iter())
            .any(|k| k.kid.is_some());
        let strict_kid = self.jwks_uri.is_some() || any_key_has_kid;
        for entry in self.static_keys.iter().chain(jwks_keys.iter()) {
            if let Some(expected_kid) = kid {
                if entry.from_jwks || strict_kid {
                    if entry.kid.as_deref() != Some(expected_kid) {
                        continue;
                    }
                } else if let Some(entry_kid) = entry.kid.as_deref()
                    && entry_kid != expected_kid
                {
                    continue;
                }
            }
            if let Some(hint) = entry.alg_hint
                && hint != alg
            {
                continue;
            }
            if verify_jwt_signature_with_key(&entry.kind, alg, signing_input, signature) {
                return true;
            }
        }
        false
    }

    fn validate_registered_claims(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
        now_unix_secs: i64,
    ) -> Result<(), &'static str> {
        let skew = i64::try_from(self.clock_skew_secs).unwrap_or(i64::MAX);

        if let Some(exp_val) = claims.get("exp") {
            let Some(exp) = exp_val.as_i64() else {
                return Err("JWT exp claim must be an integer");
            };
            if now_unix_secs > exp.saturating_add(skew) {
                return Err("JWT token expired");
            }
        } else if self.require_exp {
            return Err("JWT missing required exp claim");
        }

        if let Some(nbf_val) = claims.get("nbf") {
            let Some(nbf) = nbf_val.as_i64() else {
                return Err("JWT nbf claim must be an integer");
            };
            if now_unix_secs.saturating_add(skew) < nbf {
                return Err("JWT token not yet valid");
            }
        }

        if let Some(expected_iss) = self.expected_iss.as_deref() {
            let Some(actual_iss) = claims.get("iss").and_then(serde_json::Value::as_str) else {
                return Err("JWT missing expected iss claim");
            };
            if actual_iss != expected_iss {
                return Err("JWT issuer mismatch");
            }
        }

        if let Some(expected_aud) = self.expected_aud.as_deref() {
            let matched = match claims.get("aud") {
                Some(serde_json::Value::String(single)) => single == expected_aud,
                Some(serde_json::Value::Array(items)) => items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(|item| item == expected_aud),
                _ => false,
            };
            if !matched {
                return Err("JWT audience mismatch");
            }
        }

        Ok(())
    }

    fn challenge(&self, reason: &str) -> AuthOutcome {
        AuthOutcome::Challenge(AuthChallenge {
            status: 401,
            www_authenticate: Some(format!(
                "Bearer realm=\"{}\", error=\"invalid_token\"",
                escape_quoted_string(&self.realm)
            )),
            reason: reason.to_owned(),
        })
    }
}

fn render_claim_value(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            serde_json::to_string(value).ok()
        }
        serde_json::Value::Null => None,
    }
}

fn verify_jwt_signature_with_key(
    key: &JwtKeyKind,
    alg: JwtAlgorithm,
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    match (key, alg) {
        (JwtKeyKind::Hmac(secret), JwtAlgorithm::Hs256) => {
            let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret) else {
                return false;
            };
            mac.update(signing_input);
            mac.verify_slice(signature).is_ok()
        }
        (JwtKeyKind::Hmac(secret), JwtAlgorithm::Hs384) => {
            let Ok(mut mac) = <Hmac<Sha384> as Mac>::new_from_slice(secret) else {
                return false;
            };
            mac.update(signing_input);
            mac.verify_slice(signature).is_ok()
        }
        (JwtKeyKind::Hmac(secret), JwtAlgorithm::Hs512) => {
            let Ok(mut mac) = <Hmac<Sha512> as Mac>::new_from_slice(secret) else {
                return false;
            };
            mac.update(signing_input);
            mac.verify_slice(signature).is_ok()
        }
        (
            JwtKeyKind::RsaPublic { .. }
            | JwtKeyKind::EcPublic { .. }
            | JwtKeyKind::Ed25519Public { .. },
            _,
        ) => verify_asymmetric_signature(key, alg, signing_input, signature),
        _ => false,
    }
}

#[cfg(feature = "tls-openssl")]
fn verify_asymmetric_signature(
    key: &JwtKeyKind,
    alg: JwtAlgorithm,
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    let (spki_der, md_opt, ecdsa_coord_len): (&[u8], Option<MessageDigest>, Option<usize>) =
        match (key, alg) {
            (JwtKeyKind::RsaPublic { spki_der, .. }, JwtAlgorithm::Rs256) => {
                (spki_der, Some(MessageDigest::sha256()), None)
            }
            (JwtKeyKind::RsaPublic { spki_der, .. }, JwtAlgorithm::Rs384) => {
                (spki_der, Some(MessageDigest::sha384()), None)
            }
            (JwtKeyKind::RsaPublic { spki_der, .. }, JwtAlgorithm::Rs512) => {
                (spki_der, Some(MessageDigest::sha512()), None)
            }
            (
                JwtKeyKind::EcPublic {
                    spki_der,
                    curve: EcCurve::P256,
                    ..
                },
                JwtAlgorithm::Es256,
            ) => (spki_der, Some(MessageDigest::sha256()), Some(32)),
            (
                JwtKeyKind::EcPublic {
                    spki_der,
                    curve: EcCurve::P384,
                    ..
                },
                JwtAlgorithm::Es384,
            ) => (spki_der, Some(MessageDigest::sha384()), Some(48)),
            (JwtKeyKind::Ed25519Public { spki_der, .. }, JwtAlgorithm::EdDsa) => {
                (spki_der, None, None)
            }
            _ => return false,
        };

    let Ok(pkey): Result<PKey<Public>, _> = PKey::public_key_from_der(spki_der) else {
        return false;
    };

    let der_sig_storage: Vec<u8>;
    let sig_to_verify: &[u8] = if let Some(coord_len) = ecdsa_coord_len {
        let Some(der) = ecdsa_raw_rs_to_der(signature, coord_len) else {
            return false;
        };
        der_sig_storage = der;
        &der_sig_storage
    } else {
        signature
    };

    let Ok(mut verifier) = (match md_opt {
        Some(md) => Verifier::new(md, &pkey),
        None => Verifier::new_without_digest(&pkey),
    }) else {
        return false;
    };
    verifier
        .verify_oneshot(sig_to_verify, signing_input)
        .unwrap_or(false)
}

#[cfg(all(not(feature = "tls-openssl"), feature = "tls-rustls"))]
fn verify_asymmetric_signature(
    key: &JwtKeyKind,
    alg: JwtAlgorithm,
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    pingora_rustls::install_default_crypto_provider();
    let Some(provider) = rustls::crypto::CryptoProvider::get_default() else {
        return false;
    };
    let find_scheme = |scheme: SignatureScheme| {
        provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(s, _)| *s == scheme)
            .and_then(|(_, algs)| algs.first().copied())
    };

    match (key, alg) {
        (JwtKeyKind::RsaPublic { rsa_pk_der, .. }, JwtAlgorithm::Rs256) => {
            find_scheme(SignatureScheme::RSA_PKCS1_SHA256).is_some_and(|v| {
                v.verify_signature(rsa_pk_der, signing_input, signature)
                    .is_ok()
            })
        }
        (JwtKeyKind::RsaPublic { rsa_pk_der, .. }, JwtAlgorithm::Rs384) => {
            find_scheme(SignatureScheme::RSA_PKCS1_SHA384).is_some_and(|v| {
                v.verify_signature(rsa_pk_der, signing_input, signature)
                    .is_ok()
            })
        }
        (JwtKeyKind::RsaPublic { rsa_pk_der, .. }, JwtAlgorithm::Rs512) => {
            find_scheme(SignatureScheme::RSA_PKCS1_SHA512).is_some_and(|v| {
                v.verify_signature(rsa_pk_der, signing_input, signature)
                    .is_ok()
            })
        }
        (
            JwtKeyKind::EcPublic {
                uncompressed_point,
                curve: EcCurve::P256,
                ..
            },
            JwtAlgorithm::Es256,
        ) => {
            let Some(der_sig) = ecdsa_raw_rs_to_der(signature, 32) else {
                return false;
            };
            find_scheme(SignatureScheme::ECDSA_NISTP256_SHA256).is_some_and(|v| {
                v.verify_signature(uncompressed_point, signing_input, &der_sig)
                    .is_ok()
            })
        }
        (
            JwtKeyKind::EcPublic {
                uncompressed_point,
                curve: EcCurve::P384,
                ..
            },
            JwtAlgorithm::Es384,
        ) => {
            let Some(der_sig) = ecdsa_raw_rs_to_der(signature, 48) else {
                return false;
            };
            find_scheme(SignatureScheme::ECDSA_NISTP384_SHA384).is_some_and(|v| {
                v.verify_signature(uncompressed_point, signing_input, &der_sig)
                    .is_ok()
            })
        }
        (JwtKeyKind::Ed25519Public { raw_pub, .. }, JwtAlgorithm::EdDsa) => {
            find_scheme(SignatureScheme::ED25519).is_some_and(|v| {
                v.verify_signature(raw_pub, signing_input, signature)
                    .is_ok()
            })
        }
        _ => false,
    }
}

#[cfg(all(not(feature = "tls-openssl"), not(feature = "tls-rustls")))]
fn verify_asymmetric_signature(
    _key: &JwtKeyKind,
    _alg: JwtAlgorithm,
    _signing_input: &[u8],
    _signature: &[u8],
) -> bool {
    false
}

/// Convert raw JWS `(r || s)` ECDSA signature into ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
fn ecdsa_raw_rs_to_der(raw: &[u8], coord_len: usize) -> Option<Vec<u8>> {
    if raw.len() != coord_len * 2 {
        return None;
    }
    let (r, s) = raw.split_at_checked(coord_len)?;
    let r_der = der_encode_unsigned_integer(r);
    let s_der = der_encode_unsigned_integer(s);
    let mut seq_body = Vec::with_capacity(r_der.len() + s_der.len());
    seq_body.extend_from_slice(&r_der);
    seq_body.extend_from_slice(&s_der);
    Some(der_wrap_tlv(0x30, &seq_body))
}

fn der_encode_unsigned_integer(bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let trimmed = bytes.get(first_nonzero..).unwrap_or(&[]);
    let mut int_bytes = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        int_bytes.push(0);
    } else {
        if trimmed.first().is_some_and(|&b| (b & 0x80) != 0) {
            int_bytes.push(0);
        }
        int_bytes.extend_from_slice(trimmed);
    }
    der_wrap_tlv(0x02, &int_bytes)
}

fn der_wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_wrap_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0); // 0 unused bits
    body.extend_from_slice(bytes);
    der_wrap_tlv(0x03, &body)
}

fn parse_key_material_with_policy(
    content: &str,
    allow_oct: bool,
) -> Result<Vec<JwtKeyEntry>, AuthError> {
    let trimmed = content.trim();
    if trimmed.starts_with('{') {
        if let Ok(set) = serde_json::from_str::<JwkSetPayload>(trimmed) {
            let mut entries = Vec::with_capacity(set.keys.len());
            for jwk in set.keys {
                if let Some(entry) = parse_single_jwk(jwk, allow_oct, true)? {
                    entries.push(entry);
                }
            }
            if entries.is_empty() {
                return Err(AuthError::InvalidKeyMaterial(
                    "JWKS document contained no usable verification keys".to_owned(),
                ));
            }
            return Ok(entries);
        }
        if let Ok(single) = serde_json::from_str::<JwkPayload>(trimmed) {
            let entry = parse_single_jwk(single, allow_oct, true)?.ok_or_else(|| {
                AuthError::InvalidKeyMaterial("unsupported JWK key type".to_owned())
            })?;
            return Ok(vec![entry]);
        }
        return Err(AuthError::InvalidKeyMaterial(
            "invalid JWK/JWKS JSON document".to_owned(),
        ));
    }

    parse_pem_public_keys(trimmed)
}

fn parse_jwks_json_with_policy(
    jwks_json: &str,
    allow_oct: bool,
) -> Result<Vec<JwtKeyEntry>, AuthError> {
    let set = serde_json::from_str::<JwkSetPayload>(jwks_json)
        .map_err(|err| AuthError::JwksFetch(format!("invalid JWKS JSON: {err}")))?;
    let mut entries = Vec::with_capacity(set.keys.len());
    for jwk in set.keys {
        if let Some(entry) = parse_single_jwk(jwk, allow_oct, true)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn parse_single_jwk(
    jwk: JwkPayload,
    allow_oct: bool,
    from_jwks: bool,
) -> Result<Option<JwtKeyEntry>, AuthError> {
    let alg_hint = jwk.alg.as_deref().and_then(JwtAlgorithm::parse);
    let kind =
        match jwk.kty.as_str() {
            "RSA" => {
                let n_b64 = jwk.n.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("RSA JWK missing 'n' modulus".to_owned())
                })?;
                let e_b64 = jwk.e.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("RSA JWK missing 'e' exponent".to_owned())
                })?;
                let n_bytes = B64_URL_NO_PAD
                    .decode(n_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid RSA JWK 'n'".to_owned()))?;
                let e_bytes = B64_URL_NO_PAD
                    .decode(e_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid RSA JWK 'e'".to_owned()))?;
                build_rsa_key_kind(&n_bytes, &e_bytes)?
            }
            "EC" => {
                let crv = jwk.crv.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("EC JWK missing 'crv'".to_owned())
                })?;
                let x_b64 = jwk.x.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("EC JWK missing 'x'".to_owned())
                })?;
                let y_b64 = jwk.y.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("EC JWK missing 'y'".to_owned())
                })?;
                let x = B64_URL_NO_PAD
                    .decode(x_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid EC JWK 'x'".to_owned()))?;
                let y = B64_URL_NO_PAD
                    .decode(y_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid EC JWK 'y'".to_owned()))?;
                let (curve, expected_len) = match crv {
                    "P-256" => (EcCurve::P256, 32usize),
                    "P-384" => (EcCurve::P384, 48usize),
                    _ => return Ok(None),
                };
                if x.len() != expected_len || y.len() != expected_len {
                    return Err(AuthError::InvalidKeyMaterial(format!(
                        "EC JWK coordinate length mismatch for {crv}"
                    )));
                }
                build_ec_key_kind(curve, &x, &y)?
            }
            "OKP" => {
                let crv = jwk.crv.as_deref().unwrap_or_default();
                if crv != "Ed25519" {
                    return Ok(None);
                }
                let x_b64 = jwk.x.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("OKP JWK missing 'x'".to_owned())
                })?;
                let raw = B64_URL_NO_PAD
                    .decode(x_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid OKP JWK 'x'".to_owned()))?;
                let raw_pub: [u8; 32] = raw.try_into().map_err(|_| {
                    AuthError::InvalidKeyMaterial("Ed25519 JWK 'x' must be 32 bytes".to_owned())
                })?;
                build_ed25519_key_kind(raw_pub)
            }
            "oct" => {
                if !allow_oct {
                    return Ok(None);
                }
                let k_b64 = jwk.k.as_deref().ok_or_else(|| {
                    AuthError::InvalidKeyMaterial("oct JWK missing 'k'".to_owned())
                })?;
                let raw = B64_URL_NO_PAD
                    .decode(k_b64.as_bytes())
                    .map_err(|_| AuthError::InvalidKeyMaterial("invalid oct JWK 'k'".to_owned()))?;
                if raw.is_empty() {
                    return Err(AuthError::InvalidKeyMaterial(
                        "oct JWK 'k' must not be empty".to_owned(),
                    ));
                }
                JwtKeyKind::Hmac(Zeroizing::new(raw))
            }
            _ => return Ok(None),
        };

    Ok(Some(JwtKeyEntry {
        kid: jwk.kid,
        alg_hint,
        from_jwks,
        kind,
    }))
}

fn build_rsa_key_kind(n: &[u8], e: &[u8]) -> Result<JwtKeyKind, AuthError> {
    if n.is_empty() || e.is_empty() {
        return Err(AuthError::InvalidKeyMaterial(
            "RSA modulus/exponent must not be empty".to_owned(),
        ));
    }
    let n_tlv = der_encode_unsigned_integer(n);
    let e_tlv = der_encode_unsigned_integer(e);
    let mut seq = Vec::with_capacity(n_tlv.len() + e_tlv.len());
    seq.extend_from_slice(&n_tlv);
    seq.extend_from_slice(&e_tlv);
    let rsa_pk_der = der_wrap_tlv(0x30, &seq);

    // SPKI: SEQUENCE { AlgorithmIdentifier(rsaEncryption, NULL), BIT STRING(rsa_pk_der) }
    // OID 1.2.840.113549.1.1.1 + NULL = 06 09 2a 86 48 86 f7 0d 01 01 01 05 00
    const RSA_ALG_ID: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let bit_str = der_wrap_bit_string(&rsa_pk_der);
    let mut spki_body = Vec::with_capacity(RSA_ALG_ID.len() + bit_str.len());
    spki_body.extend_from_slice(&RSA_ALG_ID);
    spki_body.extend_from_slice(&bit_str);
    let spki_der = der_wrap_tlv(0x30, &spki_body);

    #[cfg(feature = "tls-openssl")]
    {
        let bn_n =
            BigNum::from_slice(n).map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let bn_e =
            BigNum::from_slice(e).map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let rsa = Rsa::from_public_components(bn_n, bn_e)
            .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let _ =
            PKey::from_rsa(rsa).map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
    }

    #[cfg(feature = "tls-openssl")]
    {
        Ok(JwtKeyKind::RsaPublic { spki_der })
    }
    #[cfg(not(feature = "tls-openssl"))]
    {
        let _ = spki_der;
        Ok(JwtKeyKind::RsaPublic { rsa_pk_der })
    }
}

fn build_ec_key_kind(curve: EcCurve, x: &[u8], y: &[u8]) -> Result<JwtKeyKind, AuthError> {
    let mut uncompressed_point = Vec::with_capacity(1 + x.len() + y.len());
    uncompressed_point.push(0x04);
    uncompressed_point.extend_from_slice(x);
    uncompressed_point.extend_from_slice(y);

    // AlgorithmIdentifier: SEQUENCE { OID id-ecPublicKey (1.2.840.10045.2.1), OID namedCurve }
    const EC_PUB_OID: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let curve_oid: &[u8] = match curve {
        // prime256v1: 1.2.840.10045.3.1.7
        EcCurve::P256 => &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        // secp384r1: 1.3.132.0.34
        EcCurve::P384 => &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
    };
    let mut alg_body = Vec::with_capacity(EC_PUB_OID.len() + curve_oid.len());
    alg_body.extend_from_slice(&EC_PUB_OID);
    alg_body.extend_from_slice(curve_oid);
    let alg_id = der_wrap_tlv(0x30, &alg_body);
    let bit_str = der_wrap_bit_string(&uncompressed_point);
    let mut spki_body = Vec::with_capacity(alg_id.len() + bit_str.len());
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&bit_str);
    let spki_der = der_wrap_tlv(0x30, &spki_body);

    #[cfg(feature = "tls-openssl")]
    {
        let nid = match curve {
            EcCurve::P256 => Nid::X9_62_PRIME256V1,
            EcCurve::P384 => Nid::SECP384R1,
        };
        let group = EcGroup::from_curve_name(nid)
            .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let bn_x =
            BigNum::from_slice(x).map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let bn_y =
            BigNum::from_slice(y).map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let ec_key = EcKey::from_public_key_affine_coordinates(&group, &bn_x, &bn_y)
            .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        let _ = PKey::from_ec_key(ec_key)
            .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
    }

    #[cfg(feature = "tls-openssl")]
    {
        Ok(JwtKeyKind::EcPublic { spki_der, curve })
    }
    #[cfg(not(feature = "tls-openssl"))]
    {
        let _ = spki_der;
        Ok(JwtKeyKind::EcPublic {
            uncompressed_point,
            curve,
        })
    }
}

fn build_ed25519_key_kind(raw_pub: [u8; 32]) -> JwtKeyKind {
    // SPKI for Ed25519: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING(raw_pub) }
    const ED25519_ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let bit_str = der_wrap_bit_string(&raw_pub);
    let mut spki_body = Vec::with_capacity(ED25519_ALG_ID.len() + bit_str.len());
    spki_body.extend_from_slice(&ED25519_ALG_ID);
    spki_body.extend_from_slice(&bit_str);
    let spki_der = der_wrap_tlv(0x30, &spki_body);
    #[cfg(feature = "tls-openssl")]
    {
        let _ = raw_pub;
        JwtKeyKind::Ed25519Public { spki_der }
    }
    #[cfg(not(feature = "tls-openssl"))]
    {
        let _ = spki_der;
        JwtKeyKind::Ed25519Public { raw_pub }
    }
}

fn parse_pem_public_keys(pem_str: &str) -> Result<Vec<JwtKeyEntry>, AuthError> {
    use x509_parser::pem::Pem;
    use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

    let mut entries = Vec::new();
    for pem_res in Pem::iter_from_buffer(pem_str.as_bytes()) {
        let pem = pem_res.map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
        if pem.label == "PUBLIC KEY" {
            let (_, spki) = SubjectPublicKeyInfo::from_der(&pem.contents)
                .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?;
            let oid = spki.algorithm.algorithm.to_id_string();
            let raw_key = spki.subject_public_key.data.as_ref();
            let kind = match oid.as_str() {
                "1.2.840.113549.1.1.1" => {
                    #[cfg(feature = "tls-openssl")]
                    {
                        let _ = raw_key;
                        JwtKeyKind::RsaPublic {
                            spki_der: pem.contents.clone(),
                        }
                    }
                    #[cfg(not(feature = "tls-openssl"))]
                    {
                        JwtKeyKind::RsaPublic {
                            rsa_pk_der: raw_key.to_vec(),
                        }
                    }
                }
                "1.2.840.10045.2.1" => {
                    let params = spki.algorithm.parameters.as_ref().ok_or_else(|| {
                        AuthError::InvalidKeyMaterial("EC SPKI missing curve parameters".to_owned())
                    })?;
                    let curve_oid = params
                        .as_oid()
                        .map_err(|err| AuthError::InvalidKeyMaterial(err.to_string()))?
                        .to_id_string();
                    let curve = match curve_oid.as_str() {
                        "1.2.840.10045.3.1.7" => EcCurve::P256,
                        "1.3.132.0.34" => EcCurve::P384,
                        other => {
                            return Err(AuthError::InvalidKeyMaterial(format!(
                                "unsupported EC curve OID {other}"
                            )));
                        }
                    };
                    #[cfg(feature = "tls-openssl")]
                    {
                        let _ = raw_key;
                        JwtKeyKind::EcPublic {
                            spki_der: pem.contents.clone(),
                            curve,
                        }
                    }
                    #[cfg(not(feature = "tls-openssl"))]
                    {
                        JwtKeyKind::EcPublic {
                            uncompressed_point: raw_key.to_vec(),
                            curve,
                        }
                    }
                }
                "1.3.101.112" => {
                    let raw_pub: [u8; 32] = raw_key.try_into().map_err(|_| {
                        AuthError::InvalidKeyMaterial(
                            "Ed25519 SPKI public key must be 32 bytes".to_owned(),
                        )
                    })?;
                    #[cfg(feature = "tls-openssl")]
                    {
                        let _ = raw_pub;
                        JwtKeyKind::Ed25519Public {
                            spki_der: pem.contents.clone(),
                        }
                    }
                    #[cfg(not(feature = "tls-openssl"))]
                    {
                        JwtKeyKind::Ed25519Public { raw_pub }
                    }
                }
                other => {
                    return Err(AuthError::InvalidKeyMaterial(format!(
                        "unsupported SPKI key OID '{other}'"
                    )));
                }
            };
            entries.push(JwtKeyEntry {
                kid: None,
                alg_hint: None,
                from_jwks: false,
                kind,
            });
        } else if pem.label == "RSA PUBLIC KEY" {
            #[cfg(feature = "tls-openssl")]
            let kind = {
                const RSA_ALG_ID: [u8; 15] = [
                    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                    0x05, 0x00,
                ];
                let bit_str = der_wrap_bit_string(&pem.contents);
                let mut spki_body = Vec::with_capacity(RSA_ALG_ID.len() + bit_str.len());
                spki_body.extend_from_slice(&RSA_ALG_ID);
                spki_body.extend_from_slice(&bit_str);
                let spki_der = der_wrap_tlv(0x30, &spki_body);
                JwtKeyKind::RsaPublic { spki_der }
            };
            #[cfg(not(feature = "tls-openssl"))]
            let kind = JwtKeyKind::RsaPublic {
                rsa_pk_der: pem.contents.clone(),
            };
            entries.push(JwtKeyEntry {
                kid: None,
                alg_hint: None,
                from_jwks: false,
                kind,
            });
        }
    }

    if entries.is_empty() {
        return Err(AuthError::InvalidKeyMaterial(
            "PEM input contained no supported PUBLIC KEY blocks".to_owned(),
        ));
    }
    Ok(entries)
}

// ============================================================================
// API Key Authenticator (`auth_apikey*`)
// ============================================================================

#[derive(Debug, Clone)]
struct HashedApiKey {
    client_id: String,
    sha256: [u8; 32],
    key_prefix: String,
}

/// API key authenticator (`auth_apikey*`) with header/query extraction and constant-time
/// SHA-256 comparison.
#[derive(Debug, Clone)]
pub struct ApiKeyAuthenticator {
    header: Option<HeaderName>,
    query: Option<String>,
    clients: Arc<Vec<HashedApiKey>>,
}

impl ApiKeyAuthenticator {
    /// Build an [`ApiKeyAuthenticator`] from [`AuthApiKeyConfig`].
    ///
    /// Returns `Ok(None)` when `auth_apikey` is disabled (`enabled == false`).
    pub fn from_config(cfg: &AuthApiKeyConfig) -> Result<Option<Self>, AuthError> {
        if !cfg.enabled {
            return Ok(None);
        }
        if cfg.clients.is_empty() {
            return Err(AuthError::InvalidAuthConfig(
                "auth_apikey enabled without auth_apikey_client tokens".to_owned(),
            ));
        }

        let header = match cfg.header.as_deref() {
            Some(name) => Some(HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                AuthError::InvalidAuthConfig(format!("invalid auth_apikey_header '{name}': {err}"))
            })?),
            None if cfg.query.is_none() => Some(HeaderName::from_static("x-api-key")),
            None => None,
        };

        let mut clients = Vec::with_capacity(cfg.clients.len());
        for (idx, secret) in cfg.clients.iter().enumerate() {
            let digest: [u8; 32] = Sha256::digest(secret.expose().as_bytes()).into();
            let prefix = hex::encode(digest.get(..4).unwrap_or(&[]));
            clients.push(HashedApiKey {
                client_id: format!("apikey-client-{idx}"),
                sha256: digest,
                key_prefix: prefix,
            });
        }

        Ok(Some(Self {
            header,
            query: cfg.query.clone(),
            clients: Arc::new(clients),
        }))
    }

    /// Configured request header name (if header extraction is enabled).
    pub fn header_name(&self) -> Option<&HeaderName> {
        self.header.as_ref()
    }

    /// Configured query parameter name (if query extraction is enabled).
    pub fn query_param(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Authenticate an HTTP request using an [`http::HeaderMap`] and optional raw query string.
    pub fn authenticate(&self, headers: &http::HeaderMap, query: Option<&str>) -> AuthOutcome {
        let header_val = self
            .header
            .as_ref()
            .and_then(|name| headers.get(name))
            .and_then(|v| v.to_str().ok());
        self.authenticate_parts(header_val, query)
    }

    /// Authenticate from an already-extracted header value and optional raw query string.
    pub fn authenticate_parts(
        &self,
        header_value: Option<&str>,
        query: Option<&str>,
    ) -> AuthOutcome {
        let candidate = header_value
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(std::borrow::Cow::Borrowed)
            .or_else(|| {
                let param_name = self.query.as_deref()?;
                let raw_query = query?;
                extract_query_param(raw_query, param_name)
            });

        let Some(token) = candidate else {
            return AuthOutcome::Challenge(AuthChallenge {
                status: 401,
                www_authenticate: None,
                reason: "missing API key".to_owned(),
            });
        };

        let candidate_digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        // Scan every client hash in constant time so key index is not leaked by early exit.
        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in self.clients.iter().enumerate() {
            if bool::from(candidate_digest.ct_eq(&entry.sha256)) && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }

        if let Some(idx) = matched_idx
            && let Some(entry) = self.clients.get(idx)
        {
            let mut claims = BTreeMap::new();
            claims.insert("client_id".to_owned(), entry.client_id.clone());
            claims.insert("key_sha256_prefix".to_owned(), entry.key_prefix.clone());
            return AuthOutcome::Authenticated(AuthIdentity {
                scheme: AuthScheme::ApiKey,
                subject: Some(entry.client_id.clone()),
                claims,
            });
        }

        AuthOutcome::Challenge(AuthChallenge {
            status: 403,
            www_authenticate: None,
            reason: "invalid API key".to_owned(),
        })
    }
}

fn extract_query_param<'a>(raw_query: &'a str, key: &str) -> Option<std::borrow::Cow<'a, str>> {
    let trimmed = raw_query.strip_prefix('?').unwrap_or(raw_query);
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode_str(k) == key {
            let decoded = percent_decode_str(v);
            if !decoded.is_empty() {
                return Some(std::borrow::Cow::Owned(decoded));
            }
        }
    }
    None
}

fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// HMAC Request Signature Authenticator (`auth_hmac*`)
// ============================================================================

/// Supported HMAC digest algorithms (`auth_hmac_alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HmacAlgorithm {
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA384.
    Sha384,
    /// HMAC-SHA512.
    Sha512,
}

impl HmacAlgorithm {
    /// Parse an `auth_hmac_alg` string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "sha256" | "hmac-sha256" => Some(Self::Sha256),
            "sha384" | "hmac-sha384" => Some(Self::Sha384),
            "sha512" | "hmac-sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

#[derive(Debug, Default)]
struct HmacReplayCache {
    entries: AHashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl HmacReplayCache {
    fn check_and_insert(&mut self, digest: [u8; 32], now: Instant, ttl: Duration) -> bool {
        while let Some((front_key, front_exp)) = self.order.front().copied() {
            if front_exp <= now {
                self.order.pop_front();
                if self.entries.get(&front_key).is_some_and(|&exp| exp <= now) {
                    self.entries.remove(&front_key);
                }
            } else {
                break;
            }
        }
        if self.entries.get(&digest).is_some_and(|&exp| exp > now) {
            return false;
        }
        if self.entries.len() >= MAX_HMAC_REPLAY_ENTRIES {
            return false;
        }
        let exp = now + ttl;
        self.entries.insert(digest, exp);
        self.order.push_back((digest, exp));
        true
    }
}

/// Request HMAC signature verifier (`auth_hmac*`).
#[derive(Debug, Clone)]
pub struct HmacAuthenticator {
    header: HeaderName,
    secret: Zeroizing<Vec<u8>>,
    alg: HmacAlgorithm,
    replay_cache: Arc<Mutex<HmacReplayCache>>,
}

impl HmacAuthenticator {
    /// Build an [`HmacAuthenticator`] from [`AuthHmacConfig`].
    ///
    /// Returns `Ok(None)` when `auth_hmac` is disabled (`enabled == false`).
    pub fn from_config(cfg: &AuthHmacConfig) -> Result<Option<Self>, AuthError> {
        if !cfg.enabled {
            return Ok(None);
        }
        let secret = cfg
            .secret
            .as_ref()
            .ok_or_else(|| AuthError::InvalidAuthConfig("auth_hmac missing secret".to_owned()))?;
        if secret.expose().is_empty() {
            return Err(AuthError::InvalidAuthConfig(
                "auth_hmac secret must not be empty".to_owned(),
            ));
        }
        let header_str = cfg.header.as_deref().unwrap_or("X-Signature");
        let header = HeaderName::from_bytes(header_str.as_bytes()).map_err(|err| {
            AuthError::InvalidAuthConfig(format!("invalid auth_hmac_header '{header_str}': {err}"))
        })?;
        let alg = match cfg.alg.as_deref() {
            Some(raw) => HmacAlgorithm::parse(raw).ok_or_else(|| {
                AuthError::InvalidAuthConfig(format!("invalid auth_hmac_alg '{raw}'"))
            })?,
            None => HmacAlgorithm::Sha256,
        };

        Ok(Some(Self {
            header,
            secret: Zeroizing::new(secret.expose().as_bytes().to_vec()),
            alg,
            replay_cache: Arc::new(Mutex::new(HmacReplayCache::default())),
        }))
    }

    /// Configured signature header name.
    pub fn header_name(&self) -> &HeaderName {
        &self.header
    }

    /// Configured HMAC digest algorithm.
    pub const fn algorithm(&self) -> HmacAlgorithm {
        self.alg
    }

    /// Construct the canonical signing payload over method, URI, timestamp, and body digest:
    /// `"{METHOD}\n{URI}\n{TIMESTAMP}\n{BODY_DIGEST}"`.
    pub fn canonical_payload(
        method: &str,
        uri: &str,
        timestamp: &str,
        body_digest: &str,
    ) -> Vec<u8> {
        let cap = method.len() + uri.len() + timestamp.len() + body_digest.len() + 3;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(method.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(uri.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(timestamp.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(body_digest.as_bytes());
        out
    }

    /// Compute the SHA-256 hex digest of an HTTP request body for canonical signing.
    pub fn body_sha256_hex(body: &[u8]) -> String {
        let digest: [u8; 32] = Sha256::digest(body).into();
        hex::encode(digest)
    }

    /// Verify a hex or base64 HMAC signature (with optional `sha256=`/`hmac-sha256=` prefix)
    /// over `payload` in constant time.
    pub fn verify_signature(&self, payload: &[u8], signature_header: &str) -> bool {
        let trimmed = signature_header.trim();
        let raw_sig = if let Some((prefix, rest)) = trimmed.split_once('=') {
            // Only strip an algorithm prefix if it actually names a digest algorithm; base64 padding `=`
            // appears at the end where `rest` is empty.
            if rest.is_empty() {
                trimmed
            } else {
                let Some(prefix_alg) = HmacAlgorithm::parse(prefix.trim()) else {
                    return false;
                };
                if prefix_alg != self.alg {
                    return false;
                }
                rest.trim()
            }
        } else {
            trimmed
        };

        let expected_len = self.alg.digest_len();
        let decoded = if raw_sig.len() == expected_len * 2 {
            match hex::decode(raw_sig) {
                Ok(bytes) => bytes,
                Err(_) => return false,
            }
        } else if let Ok(bytes) = B64_STD.decode(raw_sig.as_bytes()) {
            bytes
        } else if let Ok(bytes) = B64_URL_NO_PAD.decode(raw_sig.as_bytes()) {
            bytes
        } else {
            return false;
        };

        match self.alg {
            HmacAlgorithm::Sha256 => {
                let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret) else {
                    return false;
                };
                mac.update(payload);
                mac.verify_slice(&decoded).is_ok()
            }
            HmacAlgorithm::Sha384 => {
                let Ok(mut mac) = <Hmac<Sha384> as Mac>::new_from_slice(&self.secret) else {
                    return false;
                };
                mac.update(payload);
                mac.verify_slice(&decoded).is_ok()
            }
            HmacAlgorithm::Sha512 => {
                let Ok(mut mac) = <Hmac<Sha512> as Mac>::new_from_slice(&self.secret) else {
                    return false;
                };
                mac.update(payload);
                mac.verify_slice(&decoded).is_ok()
            }
        }
    }

    /// Verify a request's HMAC signature over canonical method + URI + timestamp + body digest.
    pub fn authenticate(
        &self,
        method: &str,
        uri: &str,
        timestamp: Option<&str>,
        body_digest: Option<&str>,
        signature_header: Option<&str>,
        max_timestamp_skew: Option<Duration>,
    ) -> AuthOutcome {
        let Some(sig) = signature_header.map(str::trim).filter(|s| !s.is_empty()) else {
            return AuthOutcome::Challenge(AuthChallenge {
                status: 401,
                www_authenticate: None,
                reason: "missing HMAC signature header".to_owned(),
            });
        };

        let ts_str = timestamp.map(str::trim).unwrap_or("");
        if let Some(max_skew) = max_timestamp_skew {
            let Ok(ts_secs) = ts_str.parse::<i64>() else {
                return AuthOutcome::Challenge(AuthChallenge {
                    status: 401,
                    www_authenticate: None,
                    reason: "invalid HMAC timestamp".to_owned(),
                });
            };
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let skew_secs = i64::try_from(max_skew.as_secs()).unwrap_or(i64::MAX);
            if now_secs.abs_diff(ts_secs) > skew_secs.unsigned_abs() {
                return AuthOutcome::Challenge(AuthChallenge {
                    status: 401,
                    www_authenticate: None,
                    reason: "HMAC request timestamp outside allowed skew".to_owned(),
                });
            }
        }

        let payload = Self::canonical_payload(method, uri, ts_str, body_digest.unwrap_or(""));
        if self.verify_signature(&payload, sig) {
            let mut h = Sha256::new();
            h.update(self.alg.name().as_bytes());
            h.update([0]);
            h.update(&payload);
            let replay_key: [u8; 32] = h.finalize().into();
            let ttl = max_timestamp_skew
                .unwrap_or(Duration::from_secs(300))
                .max(Duration::from_secs(1));
            let accepted = match self.replay_cache.lock() {
                Ok(mut guard) => guard.check_and_insert(replay_key, Instant::now(), ttl),
                Err(_) => false,
            };
            if !accepted {
                return AuthOutcome::Challenge(AuthChallenge {
                    status: 401,
                    www_authenticate: None,
                    reason: "HMAC request replay detected".to_owned(),
                });
            }
            let mut claims = BTreeMap::new();
            claims.insert("hmac_alg".to_owned(), self.alg.name().to_owned());
            AuthOutcome::Authenticated(AuthIdentity {
                scheme: AuthScheme::Hmac,
                subject: Some(format!("hmac-{}", self.alg.name())),
                claims,
            })
        } else {
            AuthOutcome::Challenge(AuthChallenge {
                status: 401,
                www_authenticate: None,
                reason: "HMAC signature mismatch".to_owned(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nginora_config::SecretString;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn hmac_replay_cache_saturation_never_evicts_live_digest() {
        let mut cache = HmacReplayCache::default();
        let now = Instant::now();
        let ttl = Duration::from_secs(120);
        for idx in 0..MAX_HMAC_REPLAY_ENTRIES {
            let mut digest = [0u8; 32];
            if let Some(prefix) = digest.get_mut(..8) {
                prefix.copy_from_slice(&(idx as u64).to_le_bytes());
            }
            assert!(cache.check_and_insert(digest, now, ttl));
        }
        let mut overflow = [0u8; 32];
        if let Some(prefix) = overflow.get_mut(..8) {
            prefix.copy_from_slice(&(MAX_HMAC_REPLAY_ENTRIES as u64).to_le_bytes());
        }
        assert!(!cache.check_and_insert(overflow, now, ttl));
        let mut original = [0u8; 32];
        if let Some(prefix) = original.get_mut(..8) {
            prefix.copy_from_slice(&0_u64.to_le_bytes());
        }
        assert!(!cache.check_and_insert(original, now, ttl));
        assert!(cache.check_and_insert(overflow, now + ttl, ttl));
    }

    #[test]
    fn htpasswd_verifies_apr1_sha_ssha_sha256_sha512_and_bcrypt_vectors() -> TestResult {
        // Official OpenBSD / Apache / Drepper test vectors
        let htpasswd = "\
# comment line

apr_user:$apr1$12345678$4GdAkRFE4EJOZKwlclo3v1
sha_user:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=
sha256_user:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5
sha512_user:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1
bcrypt_2y_user:$2y$05$zHs4DkOOGR6N.N9E.5HkrOPu9wG4OL.3t0N7D7KQ67GZwB71Qc9AW
bcrypt_2y_empty:$2y$04$aC.3E27h6Se7l1DPl4eTs.5YkzBrq28n8Qn.zD7toF0vx6FIaYI56
bcrypt_2a_u:$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW
bcrypt_2a_uu:$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK
bcrypt_2a_uuu:$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a
bcrypt_2y_72:$2y$05$puP8MvtWSQeqBStujVF1HeU5K/ifBlfFAkOsf7Mp7buorHaLfisM.
bcrypt_2b_72:$2b$05$puP8MvtWSQeqBStujVF1HeU5K/ifBlfFAkOsf7Mp7buorHaLfisM.
";
        // Compute a genuine {SSHA} vector dynamically to include in test.
        let mut ssha_hasher = Sha1::new();
        ssha_hasher.update(b"hunter2");
        ssha_hasher.update(b"salty!");
        let mut ssha_raw = ssha_hasher.finalize().to_vec();
        ssha_raw.extend_from_slice(b"salty!");
        let ssha_line = format!("real_ssha:{{SSHA}}{}\n", B64_STD.encode(&ssha_raw));
        let full_htpasswd = format!("{htpasswd}{ssha_line}");

        let verifier = HtpasswdVerifier::parse("Nginora", &full_htpasswd)?;
        assert_eq!(verifier.user_count(), 12);

        // $apr1$
        assert!(verifier.verify_sync("apr_user", "myPassword"));
        assert!(!verifier.verify_sync("apr_user", "wrongPassword"));
        // {SHA} ("password")
        assert!(verifier.verify_sync("sha_user", "password"));
        assert!(!verifier.verify_sync("sha_user", "Password"));
        // {SSHA} ("hunter2")
        assert!(verifier.verify_sync("real_ssha", "hunter2"));
        assert!(!verifier.verify_sync("real_ssha", "hunter3"));
        // $5$ SHA-256-crypt
        assert!(verifier.verify_sync("sha256_user", "Hello world!"));
        assert!(!verifier.verify_sync("sha256_user", "Hello world?"));
        // $6$ SHA-512-crypt
        assert!(verifier.verify_sync("sha512_user", "Hello world!"));
        assert!(!verifier.verify_sync("sha512_user", "Hello world?"));
        // $2y$ OpenBSD/Apache bcrypt
        assert!(verifier.verify_sync("bcrypt_2y_user", "secret"));
        assert!(!verifier.verify_sync("bcrypt_2y_user", "Secret"));
        assert!(verifier.verify_sync("bcrypt_2y_empty", ""));
        assert!(!verifier.verify_sync("bcrypt_2y_empty", "a"));
        // $2a$ OpenBSD official vectors
        assert!(verifier.verify_sync("bcrypt_2a_u", "U*U"));
        assert!(verifier.verify_sync("bcrypt_2a_uu", "U*U*"));
        assert!(verifier.verify_sync("bcrypt_2a_uuu", "U*U*U"));
        // $2b$ / $2y$ 72-byte truncation vector (verified with Apache htpasswd)
        for user in ["bcrypt_2b_72", "bcrypt_2y_72"] {
            assert!(verifier.verify_sync(
                user,
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789chars after 72 are ignored"
            ));
            assert!(verifier.verify_sync(
                user,
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            ));
            assert!(!verifier.verify_sync(
                user,
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345678X"
            ));
        }

        // Cache hit path on repeat call
        assert!(verifier.verify_sync("bcrypt_2y_user", "secret"));
        assert!(!verifier.verify_sync("unknown_user", "secret"));
        Ok(())
    }

    struct TestTempDir(std::path::PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Result<Self, std::io::Error> {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nginora-auth-test-{prefix}-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path)?;
            Ok(Self(path))
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn htpasswd_file_loader_rejects_oversized_file() -> TestResult {
        let dir = TestTempDir::new("htpasswd_size")?;
        let path = dir.path().join("htpasswd");
        std::fs::write(&path, vec![b'x'; MAX_HTPASSWD_FILE_BYTES + 1])?;
        assert!(matches!(
            HtpasswdVerifier::from_file_blocking("realm", &path),
            Err(AuthError::Io { .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn htpasswd_async_basic_header_and_cache_miss_offload() -> TestResult {
        let dir = TestTempDir::new("htpasswd")?;
        let path = dir.path().join("htpasswd");
        std::fs::write(
            &path,
            "alice:$2y$05$zHs4DkOOGR6N.N9E.5HkrOPu9wG4OL.3t0N7D7KQ67GZwB71Qc9AW\n",
        )?;

        let verifier = HtpasswdVerifier::from_file("Admin \"Zone\"", &path).await?;
        let good_hdr = format!("Basic {}", B64_STD.encode(b"alice:secret"));
        match verifier
            .authenticate_authorization_header(Some(&good_hdr))
            .await
        {
            AuthOutcome::Authenticated(id) => {
                assert_eq!(id.scheme, AuthScheme::Basic);
                assert_eq!(id.subject.as_deref(), Some("alice"));
            }
            other => return Err(format!("expected Authenticated, got {other:?}").into()),
        }

        let bad_hdr = format!("Basic {}", B64_STD.encode(b"alice:wrong"));
        match verifier
            .authenticate_authorization_header(Some(&bad_hdr))
            .await
        {
            AuthOutcome::Challenge(ch) => {
                assert_eq!(ch.status, 401);
                assert_eq!(
                    ch.www_authenticate.as_deref(),
                    Some("Basic realm=\"Admin \\\"Zone\\\"\"")
                );
            }
            other => return Err(format!("expected Challenge, got {other:?}").into()),
        }
        Ok(())
    }

    fn sign_hs256_jwt(
        header_json: &str,
        claims_json: &str,
        secret: &[u8],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let h = B64_URL_NO_PAD.encode(header_json.as_bytes());
        let p = B64_URL_NO_PAD.encode(claims_json.as_bytes());
        let input = format!("{h}.{p}");
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)?;
        mac.update(input.as_bytes());
        let sig = B64_URL_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{input}.{sig}"))
    }

    #[test]
    fn jwt_hs256_claims_exp_nbf_iss_aud_and_alg_confusion_protection() -> TestResult {
        let cfg = AuthJwtConfig {
            realm: Some("API".to_owned()),
            secret: Some(SecretString::new("super-secret-hmac-key-32-bytes!!")),
            alg: Some("HS256".to_owned()),
            iss: Some("https://idp.example.com".to_owned()),
            aud: Some("api.example.com".to_owned()),
            ..AuthJwtConfig::default()
        };
        let auth = JwtAuthenticator::from_config_blocking(&cfg)?
            .ok_or("expected enabled JwtAuthenticator")?;

        let valid_tok = sign_hs256_jwt(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"user-42","iss":"https://idp.example.com","aud":["other","api.example.com"],"exp":2000,"nbf":1000,"role":"admin"}"#,
            b"super-secret-hmac-key-32-bytes!!",
        )?;

        match auth.verify_token_at(&valid_tok, 1500) {
            AuthOutcome::Authenticated(id) => {
                assert_eq!(id.scheme, AuthScheme::Jwt);
                assert_eq!(id.subject.as_deref(), Some("user-42"));
                assert_eq!(id.claims.get("role").map(String::as_str), Some("admin"));
            }
            other => return Err(format!("expected Authenticated, got {other:?}").into()),
        }

        // Clock skew: 2050 <= 2000 + 60 passes, 2061 fails
        assert!(matches!(
            auth.verify_token_at(&valid_tok, 2050),
            AuthOutcome::Authenticated(_)
        ));
        assert!(matches!(
            auth.verify_token_at(&valid_tok, 2061),
            AuthOutcome::Challenge(_)
        ));
        // Before nbf - skew
        assert!(matches!(
            auth.verify_token_at(&valid_tok, 900),
            AuthOutcome::Challenge(_)
        ));
        // Wrong issuer
        let wrong_iss = sign_hs256_jwt(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"u","iss":"https://evil.example","aud":"api.example.com","exp":2000}"#,
            b"super-secret-hmac-key-32-bytes!!",
        )?;
        assert!(matches!(
            auth.verify_token_at(&wrong_iss, 1500),
            AuthOutcome::Challenge(_)
        ));
        // Reject alg=none
        let none_tok = format!(
            "{}.{}.sig",
            B64_URL_NO_PAD.encode(br#"{"alg":"none"}"#),
            B64_URL_NO_PAD.encode(
                br#"{"sub":"u","iss":"https://idp.example.com","aud":"api.example.com","exp":2000}"#
            )
        );
        assert!(matches!(
            auth.verify_token_at(&none_tok, 1500),
            AuthOutcome::Challenge(_)
        ));
        Ok(())
    }

    #[test]
    fn jwt_rsa_and_ecdsa_jwk_and_pem_verification_works_under_both_tls_features() -> TestResult {
        #[cfg(feature = "tls-openssl")]
        {
            use openssl::ec::{EcGroup, EcKey};
            use openssl::nid::Nid;
            use openssl::pkey::PKey;
            use openssl::rsa::Rsa;
            use openssl::sign::Signer;

            // 1) RSA-2048 RS256 via PEM + JWK
            let rsa = Rsa::generate(2048)?;
            let rsa_pkey = PKey::from_rsa(rsa.clone())?;
            let rsa_pem = String::from_utf8(rsa.public_key_to_pem()?)?;
            let n_b64 = B64_URL_NO_PAD.encode(rsa.n().to_vec());
            let e_b64 = B64_URL_NO_PAD.encode(rsa.e().to_vec());

            let h = B64_URL_NO_PAD.encode(br#"{"alg":"RS256","kid":"rsa-1","typ":"JWT"}"#);
            let p = B64_URL_NO_PAD.encode(br#"{"sub":"rsa-user","exp":4102444800}"#);
            let signing_input = format!("{h}.{p}");
            let mut signer = Signer::new(MessageDigest::sha256(), &rsa_pkey)?;
            signer.update(signing_input.as_bytes())?;
            let sig = signer.sign_to_vec()?;
            let jwt = format!("{signing_input}.{}", B64_URL_NO_PAD.encode(&sig));

            let dir = TestTempDir::new("jwt-openssl")?;
            let pem_path = dir.path().join("rsa.pub");
            std::fs::write(&pem_path, &rsa_pem)?;

            let cfg_pem = AuthJwtConfig {
                realm: Some("RSA".to_owned()),
                key_file: Some(pem_path.display().to_string()),
                alg: Some("RS256".to_owned()),
                ..AuthJwtConfig::default()
            };
            let auth_pem = JwtAuthenticator::from_config_blocking(&cfg_pem)?
                .ok_or("expected enabled RSA PEM auth")?;
            assert!(matches!(
                auth_pem.verify_token_at(&jwt, 1_700_000_000),
                AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("rsa-user")
            ));

            // JWK verification path
            let jwk_path = dir.path().join("jwks.json");
            let jwks_json = serde_json::json!({
                "keys": [{
                    "kty": "RSA",
                    "kid": "rsa-1",
                    "alg": "RS256",
                    "n": n_b64,
                    "e": e_b64
                }]
            })
            .to_string();
            std::fs::write(&jwk_path, &jwks_json)?;
            let cfg_jwk = AuthJwtConfig {
                realm: Some("RSA-JWK".to_owned()),
                key_file: Some(jwk_path.display().to_string()),
                alg: Some("RS256".to_owned()),
                ..AuthJwtConfig::default()
            };
            let auth_jwk = JwtAuthenticator::from_config_blocking(&cfg_jwk)?
                .ok_or("expected enabled RSA JWK auth")?;
            assert!(matches!(
                auth_jwk.verify_token_at(&jwt, 1_700_000_000),
                AuthOutcome::Authenticated(_)
            ));

            // 2) ECDSA P-256 ES256 via PEM SPKI
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let ec = EcKey::generate(&group)?;
            let ec_pkey = PKey::from_ec_key(ec.clone())?;
            let ec_pem = String::from_utf8(ec.public_key_to_pem()?)?;
            let ec_pem_path = dir.path().join("ec.pub");
            std::fs::write(&ec_pem_path, &ec_pem)?;

            let h_ec = B64_URL_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
            let p_ec = B64_URL_NO_PAD.encode(br#"{"sub":"ec-user","exp":4102444800}"#);
            let ec_input = format!("{h_ec}.{p_ec}");
            let mut ec_signer = Signer::new(MessageDigest::sha256(), &ec_pkey)?;
            ec_signer.update(ec_input.as_bytes())?;
            let der_sig = ec_signer.sign_to_vec()?;
            let ecdsa_sig = openssl::ecdsa::EcdsaSig::from_der(&der_sig)?;
            let r_bytes = ecdsa_sig.r().to_vec_padded(32)?;
            let s_bytes = ecdsa_sig.s().to_vec_padded(32)?;
            let mut raw_sig = Vec::with_capacity(64);
            raw_sig.extend_from_slice(&r_bytes);
            raw_sig.extend_from_slice(&s_bytes);
            let ec_jwt = format!("{ec_input}.{}", B64_URL_NO_PAD.encode(&raw_sig));

            let cfg_ec = AuthJwtConfig {
                realm: Some("EC".to_owned()),
                key_file: Some(ec_pem_path.display().to_string()),
                alg: Some("ES256".to_owned()),
                ..AuthJwtConfig::default()
            };
            let auth_ec = JwtAuthenticator::from_config_blocking(&cfg_ec)?
                .ok_or("expected enabled EC auth")?;
            assert!(matches!(
                auth_ec.verify_token_at(&ec_jwt, 1_700_000_000),
                AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("ec-user")
            ));
        }

        // Cross-feature RFC 8037 EdDSA (Ed25519) + JWK verification test vector (runs under BOTH
        // `tls-openssl` and `tls-rustls`!).
        let ed_jwk = serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "ed-1",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
            }]
        })
        .to_string();
        let cfg_ed = AuthJwtConfig {
            realm: Some("EdDSA".to_owned()),
            jwks_uri: Some("https://idp.example.invalid/jwks.json".to_owned()),
            alg: Some("EdDSA".to_owned()),
            ..AuthJwtConfig::default()
        };
        let auth_ed = JwtAuthenticator::from_config_blocking(&cfg_ed)?
            .ok_or("expected enabled EdDSA auth")?;
        assert_eq!(auth_ed.set_jwks_json(&ed_jwk)?, 1);
        assert_eq!(auth_ed.jwks_key_count(), 1);
        let ed_tok = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
        let jwks_loaded = auth_ed.jwks_keys.load();
        let (h_b64, rest) = ed_tok.split_once('.').ok_or("dot1")?;
        let (p_b64, s_b64) = rest.split_once('.').ok_or("dot2")?;
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig_bytes = B64_URL_NO_PAD.decode(s_b64)?;
        let ed_key = jwks_loaded.first().ok_or("missing ed key")?;
        assert!(verify_jwt_signature_with_key(
            &ed_key.kind,
            JwtAlgorithm::EdDsa,
            signing_input.as_bytes(),
            &sig_bytes
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn jwt_key_loader_rejects_fifo_without_blocking() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestTempDir::new("jwt-key-fifo")?;
        let fifo = dir.path().join("key.pem");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))?;
        let cfg = AuthJwtConfig {
            realm: Some("test".to_owned()),
            key_file: Some(fifo.display().to_string()),
            ..AuthJwtConfig::default()
        };
        let started = Instant::now();
        assert!(JwtAuthenticator::from_config_blocking(&cfg).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
        Ok(())
    }

    #[test]
    fn jwt_rsa_and_ecdsa_static_jwk_vectors_run_under_all_features() -> TestResult {
        let oct_jwks = serde_json::json!({
            "keys": [{
                "kty": "oct",
                "kid": "k1",
                "alg": "HS256",
                "k": B64_URL_NO_PAD.encode(b"shared-jwk-secret")
            }]
        })
        .to_string();
        let cfg = AuthJwtConfig {
            realm: Some("JWKS".to_owned()),
            jwks_uri: Some("https://idp.example.invalid/jwks.json".to_owned()),
            alg: Some("HS256".to_owned()),
            ..AuthJwtConfig::default()
        };
        let auth =
            JwtAuthenticator::from_config_blocking(&cfg)?.ok_or("expected enabled oct auth")?;
        assert_eq!(auth.set_jwks_json(&oct_jwks)?, 1);
        let tok = sign_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1"}"#,
            r#"{"sub":"jwk-oct-user","exp":4102444800}"#,
            b"shared-jwk-secret",
        )?;
        assert!(matches!(
            auth.verify_token_at(&tok, 1_700_000_000),
            AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("jwk-oct-user")
        ));

        // Verify genuine RS256 (RSA-2048) and ES256 (P-256) PEM-backed JWT vectors under both
        // `tls-openssl` and `tls-rustls`.
        let dir = TestTempDir::new("jwt-cross-feature")?;
        let rsa_pem_path = dir.path().join("static_rsa.pub");
        std::fs::write(
            &rsa_pem_path,
            "-----BEGIN PUBLIC KEY-----\n\
             MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvBxsntHY/p6J6IA//vqs\n\
             DBHGnKOUYAN+9RxHbQiW95h/t8+Pp9q81GjCjfKYePixKfJrM+02K7M6YXuaYHxz\n\
             FIo50+uGN07xjUiO6c770afUlyPmsGoocSKmd5s4ycJWkOPJqjN2tYVeo6wES8DM\n\
             TIbue7moSlUQ8v0OkcKrzB9Ge1xo/3LOdsNQ8QQ9JN97/leNoyJUSy5hzQZvuarR\n\
             5nH6sgk81AGzYFY9zVUfMxn5ARzsNSJYjDeZgWF47SGY/+0P5D2ltkB5OBUJWps1\n\
             X07Pwo92x0CKxr6zWkI2gRsM787qp0B8gComtoxra2KTJ94G5roosOprLVmMDxNe\n\
             TQIDAQAB\n\
             -----END PUBLIC KEY-----\n",
        )?;
        let rsa_cfg = AuthJwtConfig {
            realm: Some("CrossRSA".to_owned()),
            key_file: Some(rsa_pem_path.display().to_string()),
            alg: Some("RS256".to_owned()),
            ..AuthJwtConfig::default()
        };
        let rsa_auth =
            JwtAuthenticator::from_config_blocking(&rsa_cfg)?.ok_or("expected enabled RSA auth")?;
        let rsa_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdGF0aWMtcnNhLTIwNDgiLCJleHAiOjQxMDI0NDQ4MDB9.C_oWo-bsyExM-ovOiLTGgj_co-4P4EZls-YbZBmqZoGKpfQbAYqCZdznkIcWR_9rkJ_KIwIyFZNRwM7pfQXteZ6LuquJBNxdmmG0i1JWa4r5eA4cRpSQwk6eNP0vHHulnJSYiY42J0YcIo5h3sbomn5hCOipbRjc72axyUsD_s89WrdjyZKj9ZyNmzhw0mblMPTqpR4s4GaYeUu2kdHHEpYWBra8JJjaZm3jBs4X-JY3X5CA2m8wZgyD_6nHQODyW--8D9fnOlgapq7MtyZszFt4UCc7x9Lo0qWnkI9YDofMGUcUZkwRPnLHv-UcXI68x_Z_t_70BeD1vnJdwj4gwA";
        assert!(matches!(
            rsa_auth.verify_token_at(rsa_jwt, 1_700_000_000),
            AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("static-rsa-2048")
        ));

        let ec_pem_path = dir.path().join("static_ec.pub");
        std::fs::write(
            &ec_pem_path,
            "-----BEGIN PUBLIC KEY-----\n\
             MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDehReKFs7Yj/ugoOEsaVCozBR3nE\n\
             YSWaSLHCrKPEek8qDBZ9EUeqD6Gwq7NLkjR3XRzQ/ajXgT7op8yJIN9wCQ==\n\
             -----END PUBLIC KEY-----\n",
        )?;
        let ec_cfg = AuthJwtConfig {
            realm: Some("CrossEC".to_owned()),
            key_file: Some(ec_pem_path.display().to_string()),
            alg: Some("ES256".to_owned()),
            ..AuthJwtConfig::default()
        };
        let ec_auth =
            JwtAuthenticator::from_config_blocking(&ec_cfg)?.ok_or("expected enabled EC auth")?;
        let ec_jwt = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdGF0aWMtZWMtcDI1NiIsImV4cCI6NDEwMjQ0NDgwMH0.e_f8iCbIhhka8sQzVQbdYRkP5HE_BALXX_mtVzCxyokkAkefwLWEQwGwpfCLQz4fe_aaDNeo73tlNcCnNKbXGw";
        assert!(matches!(
            ec_auth.verify_token_at(ec_jwt, 1_700_000_000),
            AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("static-ec-p256")
        ));

        // Verify invalid RSA/EC signatures fail cleanly without panicking under both features.
        let rsa_key = build_rsa_key_kind(&[0x80; 256], &[0x01, 0x00, 0x01])?;
        assert!(!verify_jwt_signature_with_key(
            &rsa_key,
            JwtAlgorithm::Rs256,
            b"header.payload",
            &[0xaa; 256]
        ));
        let ec_pt = B64_STD.decode(
            "BA3oUXihbO2I/7oKDhLGlQqMwUd5xGElmkixwqyjxHpPKgwWfRFHqg+hsKuzS5I0d10c0P2o14E+6KfMiSDfcAk=",
        )?;
        let ec_key = build_ec_key_kind(
            EcCurve::P256,
            ec_pt.get(1..33).ok_or("missing x")?,
            ec_pt.get(33..65).ok_or("missing y")?,
        )?;
        assert!(!verify_jwt_signature_with_key(
            &ec_key,
            JwtAlgorithm::Es256,
            b"header.payload",
            &[0x33; 64]
        ));
        Ok(())
    }

    #[test]
    fn apikey_header_and_query_verification() -> TestResult {
        let cfg = AuthApiKeyConfig {
            enabled: true,
            header: Some("X-API-Key".to_owned()),
            query: Some("api_key".to_owned()),
            clients: vec![
                SecretString::new("key_alpha_123"),
                SecretString::new("key_beta_456"),
            ],
        };
        let auth = ApiKeyAuthenticator::from_config(&cfg)?.ok_or("expected enabled ApiKeyAuth")?;

        let mut headers = http::HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-api-key"),
            http::HeaderValue::from_static("key_beta_456"),
        );
        match auth.authenticate(&headers, None) {
            AuthOutcome::Authenticated(id) => {
                assert_eq!(id.scheme, AuthScheme::ApiKey);
                assert_eq!(id.subject.as_deref(), Some("apikey-client-1"));
            }
            other => return Err(format!("expected Authenticated, got {other:?}").into()),
        }

        let empty = http::HeaderMap::new();
        assert!(matches!(
            auth.authenticate(&empty, Some("foo=1&api_key=key_alpha_123")),
            AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("apikey-client-0")
        ));
        assert!(matches!(
            auth.authenticate(&empty, Some("api_key=wrong")),
            AuthOutcome::Challenge(ch) if ch.status == 403
        ));
        assert!(matches!(
            auth.authenticate(&empty, None),
            AuthOutcome::Challenge(ch) if ch.status == 401
        ));
        Ok(())
    }

    #[test]
    fn hmac_canonical_signature_hex_and_base64_verification() -> TestResult {
        let cfg = AuthHmacConfig {
            enabled: true,
            header: Some("X-Hub-Signature-256".to_owned()),
            secret: Some(SecretString::new("webhook_secret")),
            alg: Some("sha256".to_owned()),
        };
        let auth = HmacAuthenticator::from_config(&cfg)?.ok_or("expected enabled HmacAuth")?;

        let body_digest = HmacAuthenticator::body_sha256_hex(br#"{"event":"push"}"#);
        let canonical = HmacAuthenticator::canonical_payload(
            "POST",
            "/hooks/github",
            "1700000000",
            &body_digest,
        );
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"webhook_secret")?;
        mac.update(&canonical);
        let raw_sig = mac.finalize().into_bytes();

        let hex_hdr = format!("sha256={}", hex::encode(raw_sig));
        assert!(matches!(
            auth.authenticate(
                "POST",
                "/hooks/github",
                Some("1700000000"),
                Some(&body_digest),
                Some(&hex_hdr),
                None
            ),
            AuthOutcome::Authenticated(id) if id.scheme == AuthScheme::Hmac
        ));

        let canonical_b64 = HmacAuthenticator::canonical_payload(
            "POST",
            "/hooks/github-b64",
            "1700000001",
            &body_digest,
        );
        let mut mac_b64 = <Hmac<Sha256> as Mac>::new_from_slice(b"webhook_secret")?;
        mac_b64.update(&canonical_b64);
        let b64_hdr = B64_STD.encode(mac_b64.finalize().into_bytes());
        assert!(matches!(
            auth.authenticate(
                "POST",
                "/hooks/github-b64",
                Some("1700000001"),
                Some(&body_digest),
                Some(&b64_hdr),
                None
            ),
            AuthOutcome::Authenticated(_)
        ));

        // Algorithm prefix mismatch rejected
        let wrong_prefix = format!("sha512={}", hex::encode(raw_sig));
        assert!(matches!(
            auth.authenticate(
                "POST",
                "/hooks/github",
                Some("1700000000"),
                Some(&body_digest),
                Some(&wrong_prefix),
                None
            ),
            AuthOutcome::Challenge(ch) if ch.status == 401
        ));

        // Timestamp skew check
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let fresh_ts = now_secs.to_string();
        let fresh_canon = HmacAuthenticator::canonical_payload("GET", "/v1/ping", &fresh_ts, "");
        let mut mac2 = <Hmac<Sha256> as Mac>::new_from_slice(b"webhook_secret")?;
        mac2.update(&fresh_canon);
        let fresh_sig = hex::encode(mac2.finalize().into_bytes());
        assert!(matches!(
            auth.authenticate(
                "GET",
                "/v1/ping",
                Some(&fresh_ts),
                None,
                Some(&fresh_sig),
                Some(Duration::from_secs(60))
            ),
            AuthOutcome::Authenticated(_)
        ));
        assert!(matches!(
            auth.authenticate(
                "GET",
                "/v1/ping",
                Some("100"),
                None,
                Some(&fresh_sig),
                Some(Duration::from_secs(60))
            ),
            AuthOutcome::Challenge(ch) if ch.status == 401
        ));
        Ok(())
    }

    #[tokio::test]
    async fn jwt_async_jwks_http_refresh_and_hs512() -> TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let jwks_body = serde_json::json!({
            "keys": [{
                "kty": "oct",
                "kid": "rot-1",
                "alg": "HS512",
                "k": B64_URL_NO_PAD.encode(b"rotated-jwks-hs512-secret")
            }]
        })
        .to_string();

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    jwks_body.len(),
                    jwks_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let cfg = AuthJwtConfig {
            realm: Some("JWKS-HTTP".to_owned()),
            jwks_uri: Some(format!("http://{addr}/jwks.json")),
            alg: Some("HS512".to_owned()),
            ..AuthJwtConfig::default()
        };
        let auth = JwtAuthenticator::from_config(&cfg)
            .await?
            .ok_or("expected enabled JWKS auth")?;
        assert_eq!(auth.refresh_jwks().await?, 1);
        assert_eq!(auth.jwks_key_count(), 1);
        let _ = srv.await;

        let h = B64_URL_NO_PAD.encode(br#"{"alg":"HS512","kid":"rot-1"}"#);
        let p = B64_URL_NO_PAD.encode(br#"{"sub":"jwks-http-user","exp":4102444800}"#);
        let inp = format!("{h}.{p}");
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"rotated-jwks-hs512-secret")?;
        mac.update(inp.as_bytes());
        let tok = format!(
            "{inp}.{}",
            B64_URL_NO_PAD.encode(mac.finalize().into_bytes())
        );

        assert!(matches!(
            auth.verify_token_at(&tok, 1_700_000_000),
            AuthOutcome::Authenticated(id) if id.subject.as_deref() == Some("jwks-http-user")
        ));
        Ok(())
    }
}
