import { useState } from "react";
import { motion } from "framer-motion";
import { Outlet, useLocation } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

const ROUTE_META: Record<string, { title: string; subtitle: string }> = {
  "/": {
    title: "Command center",
    subtitle: "Session overview and live backend status",
  },
  "/alerts": {
    title: "Incident intake",
    subtitle: "Submit alerts to the SentinelX analysis pipeline",
  },
  "/investigation": {
    title: "Investigation",
    subtitle: "Observed facts, hypotheses, and correlated evidence",
  },
  "/intelligence": {
    title: "Threat intelligence",
    subtitle: "Extracted IOCs and passive enrichment status",
  },
  "/agents": {
    title: "AI agent operations",
    subtitle: "Supervisor routing and recorded execution trace",
  },
  "/risk": {
    title: "Risk and response",
    subtitle: "Deterministic risk score, confidence, and pending approvals",
  },
  "/settings": {
    title: "Settings",
    subtitle: "Backend connection and session configuration",
  },
};

export function AppShell() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { pathname } = useLocation();
  const meta = ROUTE_META[pathname] ?? {
    title: "SentinelX",
    subtitle: "Security operations console",
  };

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={meta.title}
          subtitle={meta.subtitle}
          onMenuClick={() => setSidebarOpen(true)}
        />
        <main className="mx-auto w-full max-w-[1600px] flex-1 p-4 sm:p-6">
          <motion.div
            key={pathname}
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: "easeOut" }}
          >
            <Outlet />
          </motion.div>
        </main>
      </div>
    </div>
  );
}
