import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  ExternalLink, Activity, AlertTriangle, TrendingUp,
  CheckCircle, Clock, ArrowUpRight, XCircle, Shield, Zap
} from "lucide-react";

const SEVERITY_STYLES: Record<string, { label: string; cls: string }> = {
  P1_CRITICAL: { label: "P1", cls: "text-red-400 bg-red-950 border-red-900" },
  P2_HIGH:    { label: "P2", cls: "text-orange-400 bg-orange-950 border-orange-900" },
  P3_MEDIUM:  { label: "P3", cls: "text-yellow-400 bg-yellow-950 border-yellow-900" },
  P4_LOW:     { label: "P4", cls: "text-blue-400 bg-blue-950 border-blue-900" },
  P5_INFO:    { label: "P5", cls: "text-zinc-400 bg-zinc-900 border-zinc-800" },
};

const STATUS_STYLES: Record<string, { Icon: React.ElementType; cls: string }> = {
  active:         { Icon: AlertTriangle, cls: "text-red-400" },
  acknowledged:   { Icon: CheckCircle,  cls: "text-yellow-400" },
  resolved:       { Icon: CheckCircle,  cls: "text-green-400" },
  escalated:      { Icon: ArrowUpRight, cls: "text-orange-400" },
  false_positive: { Icon: XCircle,      cls: "text-zinc-500" },
};

const PRODUCT_DESCRIPTIONS: Record<string, string> = {
  redflag:       "Real-time threat exposure monitoring — DNS, TLS, email security",
  ghostout:      "Privacy erasure and data broker removal",
  codehunter:     "AI-powered bug bounty intelligence",
  argus:         "Security intelligence and CVE feeds",
  passkeyvault:  "Zero-knowledge passkey password manager",
  threatscan:    "5-layer pre-execution file scanner",
  warden:        "Automated threat response engine",
  ciphergate:    "End-to-end encrypted communications",
  stealthroute:  "Decentralized VPN alternative",
  sentinel:      "Privacy-first SIEM for small orgs",
  irongate:      "Hardware security module emulator",
  platform:     "Unified platform shell, API gateway, alert correlation",
};

export default function ProductDashboard() {
  const { productId } = useParams<{ productId: string }>();

  const { data: product } = useQuery({
    queryKey: ["product", productId],
    queryFn: async () => {
      const r = await fetch(`/api/products/${productId}`);
      if (!r.ok) throw new Error("not found");
      return r.json();
    },
    enabled: !!productId,
  });

  const { data: stats } = useQuery({
    queryKey: ["product-stats", productId],
    queryFn: async () => {
      const r = await fetch(`/api/products/${productId}/alerts/stats`);
      return r.json();
    },
    enabled: !!productId,
  });

  const { data: recentAlerts = [] } = useQuery({
    queryKey: ["product-alerts", productId],
    queryFn: async () => {
      const r = await fetch(`/api/products/${productId}/alerts?limit=10`);
      return r.json();
    },
    enabled: !!productId,
  });

  const { data: incidents = [] } = useQuery({
    queryKey: ["product-incidents", productId],
    queryFn: async () => {
      const r = await fetch(`/api/products/${productId}/incidents?limit=5`);
      return r.json();
    },
    enabled: !!productId,
  });

  const { data: predictions = [] } = useQuery({
    queryKey: ["product-predictions", productId],
    queryFn: async () => {
      const r = await fetch(`/api/products/${productId}/predictions`);
      return r.json();
    },
    enabled: !!productId,
  });

  if (!product) {
    return <div className="p-8 text-zinc-400">Loading...</div>;
  }

  const statusColor =
    product.status?.status === "online"   ? "text-green-400"  :
    product.status?.status === "degraded" ? "text-yellow-400" :
    product.status?.status === "offline"  ? "text-red-400"    : "text-zinc-400";

  const productDesc = PRODUCT_DESCRIPTIONS[productId ?? ""] ?? product.description;

  return (
    <div className="p-8">
      {/* Header */}
      <div className="flex items-start justify-between mb-6">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h1 className="text-2xl font-bold">{product.name}</h1>
            <span className={`text-xs px-2 py-0.5 rounded border capitalize ${
              product.tier === "plus"   ? "text-blue-400 bg-blue-950 border-blue-800" :
              product.tier === "free"  ? "text-zinc-400 bg-zinc-900 border-zinc-700" :
              "text-purple-400 bg-purple-950 border-purple-800"
            }`}>
              {product.tier}
            </span>
            <span className={`flex items-center gap-1.5 text-xs ${statusColor}`}>
              <span className={`w-1.5 h-1.5 rounded-full ${
                product.status?.status === "online"   ? "bg-green-400" :
                product.status?.status === "degraded" ? "bg-yellow-400" :
                product.status?.status === "offline"  ? "bg-red-400"  : "bg-zinc-600"
              }`} />
              {product.status?.status ?? "unknown"}
            </span>
          </div>
          <p className="text-zinc-400 text-sm">{productDesc}</p>
        </div>
        {product.public_url && (
          <a
            href={product.public_url}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-zinc-700 text-sm text-zinc-300 hover:bg-zinc-800 transition-colors"
          >
            <ExternalLink className="w-3.5 h-3.5" /> Open
          </a>
        )}
      </div>

      {/* Stats row */}
      {stats && (
        <div className="grid grid-cols-4 gap-4 mb-6">
          <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
            <div className="text-xs text-zinc-500 mb-1">Total Alerts</div>
            <div className="text-2xl font-bold">{stats.total ?? 0}</div>
          </div>
          <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
            <div className="text-xs text-zinc-500 mb-1">Last 24h</div>
            <div className="text-2xl font-bold text-red-400">{stats.recent_24h ?? 0}</div>
          </div>
          <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
            <div className="text-xs text-zinc-500 mb-1">Active Incidents</div>
            <div className="text-2xl font-bold text-orange-400">{incidents.length}</div>
          </div>
          <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
            <div className="text-xs text-zinc-500 mb-1">Predictions</div>
            <div className="text-2xl font-bold text-purple-400">{predictions.length}</div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-6">
        {/* Severity breakdown */}
        {stats && Object.keys(stats.by_severity ?? {}).length > 0 && (
          <div className="p-5 rounded-lg bg-zinc-900 border border-zinc-800">
            <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
              <Shield className="w-4 h-4 text-blue-400" /> Alert Breakdown
            </h2>
            <div className="space-y-2">
              {Object.entries(stats.by_severity).map(([sev, count]) => {
                const style = SEVERITY_STYLES[sev] ?? SEVERITY_STYLES.P5_INFO;
                const pct = stats.total > 0 ? ((count / stats.total) * 100).toFixed(0) : "0";
                return (
                  <div key={sev} className="flex items-center gap-3">
                    <span className={`text-xs px-1.5 py-0.5 rounded border w-8 text-center ${style.cls}`}>
                      {style.label}
                    </span>
                    <div className="flex-1 h-1.5 rounded-full bg-zinc-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          sev === "P1_CRITICAL" ? "bg-red-500" :
                          sev === "P2_HIGH"      ? "bg-orange-500" :
                          sev === "P3_MEDIUM"    ? "bg-yellow-500" :
                          "bg-zinc-600"
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <span className="text-xs text-zinc-400 w-6 text-right">{count}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Status breakdown */}
        {stats && Object.keys(stats.by_status ?? {}).length > 0 && (
          <div className="p-5 rounded-lg bg-zinc-900 border border-zinc-800">
            <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
              <Activity className="w-4 h-4 text-green-400" /> Status
            </h2>
            <div className="space-y-2">
              {Object.entries(stats.by_status).map(([status, count]) => {
                const s = STATUS_STYLES[status] ?? STATUS_STYLES.active;
                const SIcon = s.Icon;
                return (
                  <div key={status} className="flex items-center gap-2">
                    <SIcon className={`w-3.5 h-3.5 ${s.cls}`} />
                    <span className="text-sm flex-1 capitalize">{status.replace(/_/g, " ")}</span>
                    <span className="text-xs text-zinc-400">{count}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Correlated Incidents */}
      {incidents.length > 0 && (
        <div className="mt-6">
          <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <Zap className="w-4 h-4 text-orange-400" />
            Cross-Product Incidents ({incidents.length})
          </h2>
          <div className="space-y-2">
            {incidents.map((incident: any) => {
              const sev = SEVERITY_STYLES[incident.severity] ?? SEVERITY_STYLES.P5_INFO;
              return (
                <div key={incident.id} className="flex items-start gap-3 p-4 rounded-lg bg-zinc-900 border border-zinc-800">
                  <span className={`text-xs px-1.5 py-0.5 rounded border shrink-0 ${sev.cls}`}>
                    {sev.label}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm font-medium">{incident.title}</div>
                    <div className="text-xs text-zinc-500 mt-0.5">
                      {incident.alerts?.length} alerts · {incident.alert_sources?.join(", ")}
                    </div>
                  </div>
                  <span className="text-xs text-zinc-600 shrink-0">
                    {new Date(incident.created_at).toLocaleString()}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Recent Alerts */}
      {recentAlerts.length > 0 && (
        <div className="mt-6">
          <h2 className="text-sm font-semibold mb-3">Recent Alerts</h2>
          <div className="space-y-1">
            {recentAlerts.map((alert: any) => {
              const sev = SEVERITY_STYLES[alert.severity] ?? SEVERITY_STYLES.P5_INFO;
              const status = STATUS_STYLES[alert.status] ?? STATUS_STYLES.active;
              const StatusIcon = status.Icon;
              return (
                <div key={alert.id} className="flex items-start gap-3 p-3 rounded bg-zinc-900 border border-zinc-800">
                  <span className={`text-xs px-1 py-0.5 rounded border shrink-0 ${sev.cls}`}>
                    {sev.label}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm truncate">{alert.title}</div>
                    <div className="text-xs text-zinc-500">{alert.alert_type}</div>
                  </div>
                  <span className={`flex items-center gap-1 text-xs ${status.cls} shrink-0`}>
                    <StatusIcon className="w-3 h-3" />
                  </span>
                  <span className="text-xs text-zinc-600 shrink-0">
                    {new Date(alert.created_at).toLocaleString()}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Active Predictions */}
      {predictions.length > 0 && (
        <div className="mt-6">
          <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-purple-400" />
            Active Predictions
          </h2>
          <div className="space-y-2">
            {predictions.map((pred: any) => (
              <div key={pred.id} className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium">{pred.prediction.replace(/_/g, " ")}</span>
                      <span className={`text-xs px-1.5 py-0.5 rounded ${
                        pred.confidence >= 0.8 ? "bg-green-950 text-green-400 border border-green-900" :
                        pred.confidence >= 0.6 ? "bg-yellow-950 text-yellow-400 border border-yellow-900" :
                        "bg-zinc-800 text-zinc-400 border border-zinc-700"
                      }`}>
                        {Math.round(pred.confidence * 100)}% conf
                      </span>
                      <span className="text-xs text-zinc-600 font-mono">{pred.model}</span>
                    </div>
                    <p className="text-xs text-zinc-400 mt-1">{pred.explanation}</p>
                    {pred.suggested_actions?.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mt-2">
                        {pred.suggested_actions.map((action: string, i: number) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">
                            {action}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Cross-product correlation note */}
      {product.cross_product_correlation && (
        <div className="mt-6 p-5 rounded-lg bg-zinc-900 border border-zinc-800">
          <h2 className="text-sm font-semibold mb-2 flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-400" />
            Cross-Product Correlation
          </h2>
          <p className="text-sm text-zinc-400">
            This product participates in cross-product alert correlation — alerts from {product.name} are
            automatically chained with related signals from other MITHRIL products to surface multi-vector incidents.
          </p>
        </div>
      )}

      {/* Alert sources */}
      {product.alert_sources?.length > 0 && (
        <div className="mt-4">
          <h2 className="text-sm font-semibold mb-3">Alert Sources</h2>
          <div className="flex flex-wrap gap-2">
            {product.alert_sources.map((src: string) => (
              <span key={src} className="px-2.5 py-1 rounded bg-zinc-800 border border-zinc-700 text-xs">
                {src}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}