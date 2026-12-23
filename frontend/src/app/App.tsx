import { lazy, Suspense } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AnalysisProvider } from "@/app/AnalysisContext";
import { AppShell } from "@/components/layout/AppShell";
import { Skeleton } from "@/components/ui/primitives";

const OverviewPage = lazy(() =>
  import("@/pages/OverviewPage").then((m) => ({ default: m.OverviewPage }))
);
const AlertsPage = lazy(() =>
  import("@/pages/AlertsPage").then((m) => ({ default: m.AlertsPage }))
);
const InvestigationPage = lazy(() =>
  import("@/pages/InvestigationPage").then((m) => ({ default: m.InvestigationPage }))
);
const IntelligencePage = lazy(() =>
  import("@/pages/IntelligencePage").then((m) => ({ default: m.IntelligencePage }))
);
const AgentsPage = lazy(() =>
  import("@/pages/AgentsPage").then((m) => ({ default: m.AgentsPage }))
);
const RiskPage = lazy(() =>
  import("@/pages/RiskPage").then((m) => ({ default: m.RiskPage }))
);
const SettingsPage = lazy(() =>
  import("@/pages/SettingsPage").then((m) => ({ default: m.SettingsPage }))
);

function RouteFallback() {
  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
      </div>
      <Skeleton className="h-72 w-full" />
    </div>
  );
}

export function App() {
  return (
    <AnalysisProvider>
      <BrowserRouter>
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            <Route element={<AppShell />}>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/investigation" element={<InvestigationPage />} />
              <Route path="/intelligence" element={<IntelligencePage />} />
              <Route path="/agents" element={<AgentsPage />} />
              <Route path="/risk" element={<RiskPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AnalysisProvider>
  );
}
