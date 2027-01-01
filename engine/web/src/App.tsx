import { lazy, Suspense, useEffect, useState } from "react";
import { Route, Routes } from "react-router-dom";
import { get, hasToken } from "./lib/api";
import { usePrefs } from "./lib/prefs";
import { GuideProvider } from "./lib/guide";
import { StackProvider } from "./lib/stack";
import type { LaunchState } from "./lib/types";
import Sidebar from "./components/Sidebar";
import { Loading, Notice, PageHeader } from "./components/ui";

// Each page is fetched when it is first opened: the first screen does not carry the charts and
// the forms of the others.
const Overview = lazy(() => import("./pages/Overview"));
const Launch = lazy(() => import("./pages/Launch"));
const History = lazy(() => import("./pages/History"));
const RunReport = lazy(() => import("./pages/RunReport"));
const CampaignAccount = lazy(() => import("./pages/CampaignAccount"));
const Finding = lazy(() => import("./pages/Finding"));
const LatestRun = lazy(() => import("./pages/RunReport").then((page) => ({ default: page.LatestRun })));
const References = lazy(() => import("./pages/References"));
const Catalogue = lazy(() => import("./pages/Catalogue"));
const Modes = lazy(() => import("./pages/Modes"));
const Targets = lazy(() => import("./pages/Targets"));
const Remediation = lazy(() => import("./pages/Remediation"));

function Locked() {
  const { t } = usePrefs();
  return (
    <div className="max-w-xl mx-auto mt-24 px-6">
      <PageHeader title={t("locked.title")} />
      <Notice tone="human">
        <p>{t("locked.body")}</p>
        <pre className="mt-2 font-mono text-xs">{t("locked.command")}</pre>
      </Notice>
    </div>
  );
}

export default function App() {
  const [open, setOpen] = useState(hasToken());
  const [running, setRunning] = useState(false);
  const [demo, setDemo] = useState(false);
  const { t } = usePrefs();

  useEffect(() => {
    const lock = () => setOpen(false);
    window.addEventListener("lab-console-locked", lock);
    return () => window.removeEventListener("lab-console-locked", lock);
  }, []);

  // The menu shows that a test is running, on every page.
  useEffect(() => {
    if (!open) return;
    const read = () => get<LaunchState>("/api/launch").then((s) => { setRunning(s.run.state === "running"); setDemo(Boolean(s.lab.demo)); }).catch(() => undefined);
    read();
    const timer = setInterval(read, 10000);
    return () => clearInterval(timer);
  }, [open]);

  if (!open) return <Locked />;
  return (
    <GuideProvider>
      <StackProvider>
      <div className="flex min-h-screen">
        <div className="print:hidden"><Sidebar running={running} /></div>
        <main className="flex-1 min-w-0 px-6 py-5">
          <div className="max-w-6xl mx-auto">
            {demo && <div className="mb-4"><Notice tone="warn">{t("demo.banner")}</Notice></div>}
            <Suspense fallback={<Loading />}>
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/launch" element={<Launch onState={setRunning} />} />
              <Route path="/history" element={<History />} />
              <Route path="/runs/latest" element={<LatestRun />} />
              <Route path="/runs/:id" element={<RunReport />} />
              <Route path="/runs/:id/account" element={<CampaignAccount />} />
              <Route path="/runs/:id/findings/:tag" element={<Finding />} />
              <Route path="/remediation" element={<Remediation />} />
              <Route path="/targets" element={<Targets />} />
              <Route path="/catalogue" element={<Catalogue />} />
              <Route path="/modes" element={<Modes />} />
              <Route path="/references" element={<References />} />
              <Route path="*" element={<Overview />} />
            </Routes>
            </Suspense>
          </div>
        </main>
      </div>
      </StackProvider>
    </GuideProvider>
  );
}
