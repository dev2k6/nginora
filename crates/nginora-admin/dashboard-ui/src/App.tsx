import { useEffect, useState } from "react";
import { AuthModal } from "./AuthModal";
import { MobileSidebar } from "./MobileSidebar";
import { NAV, SidebarContent, TelemetryPills, TopBar } from "./Navigation";
import { CacheZones, Certificates, Overview, Upstreams, WafBans } from "./sections";
import { useDashboard } from "./useDashboard";
import { cx } from "./ui";

export function App() {
  const d = useDashboard();
  const [active, setActive] = useState("#overview");
  const [navOpen, setNavOpen] = useState(false);

  useEffect(() => {
    if (d.authOpen) setNavOpen(false);
  }, [d.authOpen]);

  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const sections = NAV.map((n) => document.querySelector(n.href)).filter((el): el is Element => el !== null);
    if (!sections.length) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (window.scrollY < 48) {
          setActive("#overview");
          return;
        }
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
        if (visible?.target.id) setActive(`#${visible.target.id}`);
      },
      { rootMargin: "-15% 0px -55% 0px", threshold: [0, 0.25, 0.5] },
    );
    const onScroll = () => {
      if (window.scrollY < 48) setActive("#overview");
    };
    sections.forEach((s) => io.observe(s));
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      io.disconnect();
      window.removeEventListener("scroll", onScroll);
    };
  }, []);

  return (
    <div className="relative min-h-screen overflow-x-clip">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:border focus:border-violet-soft/60 focus:bg-panel focus:px-3 focus:py-2 focus:text-xs focus:text-fg focus:outline-none"
      >
        Skip to main content
      </a>

      <div className="horizon" />

      <aside className="fixed inset-y-0 left-0 z-40 hidden w-52 flex-col border-r border-line bg-ink/60 px-3 py-5 backdrop-blur-xl lg:flex xl:w-56">
        <SidebarContent d={d} active={active} onSelect={setActive} />
      </aside>

      <MobileSidebar d={d} active={active} navOpen={navOpen} onSelect={setActive} onClose={() => setNavOpen(false)} />

      <div className="relative lg:pl-52 xl:pl-56">
        <TopBar d={d} navOpen={navOpen} onOpenNav={() => setNavOpen(true)} />
        <main id="main-content" className="mx-auto flex max-w-[1280px] flex-col gap-9 px-3.5 pt-6 pb-16 sm:gap-11 sm:px-5 sm:pt-8 lg:gap-12 lg:pt-10">
          <div className="fade-up">
            <p className="text-xs font-medium text-violet-soft">nginora-admin</p>
            <h1 className="mt-1 text-2xl font-medium tracking-tight text-fg sm:text-3xl lg:text-4xl">Control Plane</h1>
            <p className="mt-1.5 text-sm text-muted">Live state of listeners, upstreams, WAF, cache and certificates.</p>
            <TelemetryPills d={d} className="mt-4 lg:hidden" />
          </div>
          <Overview d={d} />
          <Upstreams d={d} />
          <WafBans d={d} />
          <CacheZones d={d} />
          <Certificates d={d} />
        </main>
      </div>

      <div
        id="toast"
        role={d.toast?.error ? "alert" : "status"}
        aria-live={d.toast?.error ? "assertive" : "polite"}
        className={cx(
          "fixed inset-x-4 bottom-4 z-50 rounded-xl border px-4 py-3 text-sm ring-1 ring-white/10 backdrop-blur-xl transition-all sm:inset-x-auto sm:right-5 sm:bottom-5 sm:max-w-sm",
          d.toast ? "translate-y-0 opacity-100" : "pointer-events-none translate-y-2 opacity-0",
          d.toast?.error ? "border-rose-400/35 bg-rose-950/70 text-rose-200" : "border-white/15 bg-panel/90 text-fg",
        )}
      >
        {d.toast?.message}
      </div>

      <AuthModal d={d} />
    </div>
  );
}
