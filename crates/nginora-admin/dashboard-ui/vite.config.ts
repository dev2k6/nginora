import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

/**
 * Client build: a single self-contained IIFE (`app.js`) + one CSS file that `build.mjs`
 * inlines into the pre-rendered HTML. `vite dev` proxies `/v1/*` to a local admin API.
 */
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    cssCodeSplit: false,
    modulePreload: false,
    rollupOptions: {
      input: "src/main.tsx",
      output: {
        format: "iife",
        entryFileNames: "app.js",
        assetFileNames: "app[extname]",
      },
    },
  },
  server: {
    proxy: {
      "/v1": process.env.NGINORA_ADMIN_URL ?? "http://127.0.0.1:9443",
    },
  },
});
