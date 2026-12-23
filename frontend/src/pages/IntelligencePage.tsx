import { useState } from "react";
import { ExternalLink, Radar } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { OrbitalIOCGraph } from "@/components/intelligence/OrbitalIOCGraph";
import type { IOC } from "@/types/sentinelx";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  StatusPill,
} from "@/components/ui/primitives";

export function IntelligencePage() {
  const { activeAnalysis } = useAnalysis();
  const [query, setQuery] = useState("");
  const [selectedIoc, setSelectedIoc] = useState<IOC | null>(null);

  if (!activeAnalysis) {
    return (
      <EmptyState
        icon={<Radar className="h-5 w-5" />}
        title="No IOC intelligence loaded"
        description="Submit an alert in Incident intake to explore extracted indicators and passive threat intelligence status."
      />
    );
  }

  const ti = activeAnalysis.threat_intelligence;
  const filteredIocs = activeAnalysis.extracted_iocs.filter((ioc) => {
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    return (
      ioc.normalized_value.toLowerCase().includes(q) ||
      ioc.type.toLowerCase().includes(q) ||
      ioc.source_field.toLowerCase().includes(q)
    );
  });

  const activeIoc = selectedIoc ?? activeAnalysis.extracted_iocs[0] ?? null;
  const activeEnrichment = activeIoc
    ? ti.results.find((r) => r.indicator === activeIoc.normalized_value)
    : undefined;

  return (
    <div className="space-y-6">
      <div className="grid gap-6 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader>
            <CardTitle>Orbital IOC map</CardTitle>
            <StatusPill status={ti.status} />
          </CardHeader>
          <CardContent>
            <OrbitalIOCGraph
              alertId={activeAnalysis.alert_id}
              iocs={activeAnalysis.extracted_iocs}
              selectedValue={activeIoc?.normalized_value ?? null}
              onSelect={setSelectedIoc}
            />
          </CardContent>
        </Card>

        <Card className="xl:col-span-4">
          <CardHeader>
            <CardTitle>Indicator inspector</CardTitle>
            <Badge className="font-mono">{ti.provider}</Badge>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            {!activeIoc ? (
              <p className="text-ink-muted">No indicators were extracted from this alert.</p>
            ) : (
              <>
                <div className="rounded-lg border border-line bg-raised p-3.5">
                  <div className="text-xs text-ink-muted">Normalized value ({activeIoc.type})</div>
                  <div className="mt-1 break-all font-mono text-sm font-medium text-accent">
                    {activeIoc.normalized_value}
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-line-subtle bg-canvas p-3">
                    <span className="text-xs text-ink-muted">Validation</span>
                    <div className="mt-1 font-medium text-ink">
                      {activeIoc.validation_status.replace(/_/g, " ")}
                    </div>
                  </div>
                  <div className="rounded-lg border border-line-subtle bg-canvas p-3">
                    <span className="text-xs text-ink-muted">Source field</span>
                    <div className="mt-1 break-all font-mono text-ink">
                      {activeIoc.source_field}
                    </div>
                  </div>
                </div>

                <div className="space-y-2 rounded-lg border border-line-subtle bg-canvas p-3.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-ink-muted">Enrichment status</span>
                    <StatusPill status={activeEnrichment?.lookup_status ?? "skipped"} />
                  </div>
                  <p className="leading-relaxed text-ink-muted">
                    {activeEnrichment?.raw_summary ??
                      activeEnrichment?.error ??
                      "No passive lookup result recorded for this indicator."}
                  </p>
                </div>

                <p className="text-xs leading-relaxed text-ink-dim">{ti.note}</p>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <div className="flex items-center gap-2.5">
            <CardTitle>Extracted indicators of compromise</CardTitle>
            <Badge>{filteredIocs.length}</Badge>
          </div>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter indicators…"
            className="rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink placeholder:text-ink-dim focus:border-accent focus:outline-none"
          />
        </CardHeader>
        <CardContent className="overflow-x-auto">
          {filteredIocs.length === 0 ? (
            <p className="text-xs text-ink-muted">No matching IOCs found for this alert.</p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-line-subtle text-ink-muted">
                  <th className="pb-2.5 pr-4 font-medium">Normalized value</th>
                  <th className="pb-2.5 pr-4 font-medium">Type</th>
                  <th className="pb-2.5 pr-4 font-medium">Validation</th>
                  <th className="pb-2.5 pr-4 font-medium">Source field</th>
                  <th className="pb-2.5 pr-4 font-medium">Detections (M/S/H)</th>
                  <th className="pb-2.5 font-medium">Lookup</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {filteredIocs.map((ioc) => {
                  const enrichment = ti.results.find((r) => r.indicator === ioc.normalized_value);
                  const counts =
                    enrichment && enrichment.lookup_status === "success"
                      ? `${enrichment.malicious_detections ?? "—"} / ${enrichment.suspicious_detections ?? "—"} / ${enrichment.harmless_detections ?? "—"}`
                      : "—";
                  return (
                    <tr
                      key={`${ioc.type}-${ioc.normalized_value}`}
                      onClick={() => setSelectedIoc(ioc)}
                      className={`cursor-pointer transition-colors ${
                        activeIoc?.normalized_value === ioc.normalized_value
                          ? "bg-raised/80"
                          : "hover:bg-raised/45"
                      }`}
                    >
                      <td className="py-3 pr-4 font-mono text-accent">
                        <div className="flex items-center gap-1.5">
                          <span>{ioc.normalized_value}</span>
                          {enrichment?.report_url ? (
                            <a
                              href={enrichment.report_url}
                              target="_blank"
                              rel="noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              className="text-ink-dim hover:text-accent"
                              title="Open provider report"
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                            </a>
                          ) : null}
                        </div>
                      </td>
                      <td className="py-3 pr-4 font-mono uppercase text-ink-muted">{ioc.type}</td>
                      <td className="py-3 pr-4 text-ink">
                        {ioc.validation_status.replace(/_/g, " ")}
                      </td>
                      <td className="py-3 pr-4 font-mono text-ink-muted">{ioc.source_field}</td>
                      <td className="py-3 pr-4 font-mono text-ink-muted">{counts}</td>
                      <td className="py-3">
                        <StatusPill status={enrichment?.lookup_status ?? "skipped"} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
