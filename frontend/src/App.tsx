import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ShellLayout } from "./components/ShellLayout";
import { OverviewPage } from "./pages/OverviewPage";
import { DiscoveryPage } from "./pages/DiscoveryPage";
import { VulnerabilitiesPage } from "./pages/VulnerabilitiesPage";
import { AiIntelligencePage } from "./pages/AiIntelligencePage";
import { AttackPathsPage } from "./pages/AttackPathsPage";
import { RiskAnalysisPage } from "./pages/RiskAnalysisPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ArchivePage } from "./pages/ArchivePage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<ShellLayout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/discovery" element={<DiscoveryPage />} />
        <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
        <Route path="/ai-intelligence" element={<AiIntelligencePage />} />
        <Route path="/attack-paths" element={<AttackPathsPage />} />
        <Route path="/risk-analysis" element={<RiskAnalysisPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/archive" element={<ArchivePage />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </QueryClientProvider>
  );
}
