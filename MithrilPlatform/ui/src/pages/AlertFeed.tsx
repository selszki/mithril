import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle, Clock, ArrowUpRight, XCircle } from "lucide-react";

const SEVERITY_STYLES: Record<string, { label: string; cls: string; Icon: React.ElementType }> = {
  P1_CRITICAL: { label: "P1", cls: "text-red-400 bg-red-950 border-red-900", Icon: AlertTriangle },
  P2_HIGH: { label: "P2", cls: "text-orange-400 bg-orange-950 border-orange-900", Icon: AlertTriangle },
  P3_MEDIUM: { label: "P3", cls: "text-yellow-400 bg-yellow-950 border-yellow-900", Icon: Clock },
  P4_LOW: { label: "P4", cls: "text-blue-400 bg-blue-950 border-blue-900", Icon: Clock },
  P5_INFO: { label: "P5", cls: "text-zinc-400 bg-zinc-900 border-zinc-800", Icon: Clock },
};

const STATUS_STYLES: Record<string, { Icon: React.ElementType; cls: string }> = {
  active: { Icon: AlertTriangle, cls: "text-red-400" },
  acknowledged: { Icon: CheckCircle, cls: "text-yellow-400" },
  resolved: { Icon: CheckCircle, cls: "text-green-400" },
  escalated: { Icon: ArrowUpRight, cls: "text-orange-400" },
  false_positive: { Icon: XCircle, cls: "text-zinc-500" },
};

export default function AlertFeed() {
  const { data: alerts = [], isLoading } = useQuery({
    queryKey: ["alerts"],
    queryFn: async () => {
      const r = await fetch("/api/alerts?limit=50");
      return r.json();
    },
  });

  if (isLoading) return <div className="p-8 text-zinc-400">Loading alerts...</div>;

  return (
    <div className="p-8">
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold">Alert Feed</h1>
          <p className="text-zinc-400 text-sm mt-1">Unified view across all products.</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-zinc-500">
          <span className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
          Live
        </div>
      </div>

      {alerts.length === 0 ? (
        <div className="text-center py-20 text-zinc-500">
          <AlertTriangle className="w-10 h-10 mx-auto mb-3 opacity-30" />
          <p>No alerts. Your systems look quiet.</p>
        </div>
      ) : (
        <div className="space-y-2">
          {alerts.map((alert: any) => {
            const sev = SEVERITY_STYLES[alert.severity] ?? SEVERITY_STYLES.P5_INFO;
            const sevIcon = sev.Icon;
            const status = STATUS_STYLES[alert.status] ?? STATUS_STYLES.active;
            const StatusIcon = status.Icon;
            return (
              <div
                key={alert.id}
                className="flex items-start gap-3 p-4 rounded-lg bg-zinc-900 border border-zinc-800 hover:border-zinc-700 transition-colors"
              >
                <sevIcon className={`w-4 h-4 mt-0.5 shrink-0 ${sev.cls.split(" ")[0]}`} />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className={`text-xs px-1.5 py-0.5 rounded border ${sev.cls}`}>{sev.label}</span>
                    <span className="text-xs text-zinc-500">{alert.source_product}</span>
                    <span className="text-xs text-zinc-600">·</span>
                    <span className="text-xs text-zinc-500">{alert.alert_type}</span>
                    {alert.correlated && (
                      <span className="text-xs px-1.5 py-0.5 rounded bg-purple-950 text-purple-400 border border-purple-900">
                        Correlated
                      </span>
                    )}
                  </div>
                  <div className="mt-1 text-sm font-medium truncate">{alert.title}</div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className={`flex items-center gap-1 text-xs ${status.cls}`}>
                    <StatusIcon className="w-3 h-3" />
                    {alert.status}
                  </span>
                  <span className="text-xs text-zinc-600">
                    {new Date(alert.created_at).toLocaleString()}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
