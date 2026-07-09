import { useQuery } from "@tanstack/react-query";
import { Brain, TrendingUp, ChevronRight, AlertTriangle } from "lucide-react";
import { Link } from "react-router-dom";

export default function Predictions() {
  const { data: predictions = [], isLoading } = useQuery({
    queryKey: ["predictions"],
    queryFn: async () => {
      const r = await fetch("/api/alerts/predictions");
      return r.json();
    },
  });

  const { data: incidents = [] } = useQuery({
    queryKey: ["correlated"],
    queryFn: async () => {
      const r = await fetch("/api/alerts/correlated");
      return r.json();
    },
  });

  if (isLoading) return <div className="p-8 text-zinc-400">Loading predictions...</div>;

  return (
    <div className="p-8">
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Brain className="w-5 h-5 text-purple-400" />
            Predictions
          </h1>
          <p className="text-zinc-400 text-sm mt-1">ML-powered threat predictions + cross-product incidents.</p>
        </div>
        <span className="text-xs px-2 py-1 rounded bg-purple-950 text-purple-400 border border-purple-900">
          v1 rule-based
        </span>
      </div>

      <div className="grid grid-cols-3 gap-4 mb-8">
        <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
          <div className="text-xs text-zinc-500 mb-1">Active Predictions</div>
          <div className="text-2xl font-bold text-purple-400">{predictions.length}</div>
        </div>
        <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
          <div className="text-xs text-zinc-500 mb-1">Correlated Incidents</div>
          <div className="text-2xl font-bold text-red-400">{incidents.length}</div>
        </div>
        <div className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
          <div className="text-xs text-zinc-500 mb-1">Model</div>
          <div className="text-sm font-medium text-zinc-300">rule_v1 + rule_v1_chain</div>
        </div>
      </div>

      {incidents.length > 0 && (
        <div className="mb-8">
          <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            Cross-Product Incidents
          </h2>
          <div className="space-y-2">
            {incidents.map((incident: any) => (
              <div key={incident.id} className="flex items-start gap-3 p-4 rounded-lg bg-zinc-900 border border-zinc-800">
                <div className={`text-xs px-1.5 py-0.5 rounded border ${
                  incident.severity === "P1_CRITICAL" ? "text-red-400 bg-red-950 border-red-900" :
                  incident.severity === "P2_HIGH" ? "text-orange-400 bg-orange-950 border-orange-900" :
                  "text-yellow-400 bg-yellow-950 border-yellow-900"
                }`}>
                  {incident.severity?.replace("P1_", "P1: ").replace("P2_", "P2: ").replace("P3_", "P3: ")}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="text-sm font-medium">{incident.title}</div>
                  <div className="text-xs text-zinc-500 mt-1">
                    {incident.alerts?.length} alerts · {incident.alert_sources?.join(", ")}
                  </div>
                </div>
                <Link
                  to={`/alerts?incident=${incident.id}`}
                  className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300"
                >
                  View <ChevronRight className="w-3 h-3" />
                </Link>
              </div>
            ))}
          </div>
        </div>
      )}

      <div>
        <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <TrendingUp className="w-4 h-4 text-purple-400" />
          Active Predictions
        </h2>
        {predictions.length === 0 ? (
          <div className="text-center py-16 text-zinc-500">
            <Brain className="w-10 h-10 mx-auto mb-3 opacity-30" />
            <p>No active predictions. Alerts are being analyzed.</p>
          </div>
        ) : (
          <div className="space-y-2">
            {predictions.map((pred: any) => (
              <div key={pred.id} className="p-4 rounded-lg bg-zinc-900 border border-zinc-800">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium">{pred.prediction.replace(/_/g, " ")}</span>
                      <span className={`text-xs px-2 py-0.5 rounded ${
                        pred.confidence >= 0.8 ? "bg-green-950 text-green-400 border border-green-900" :
                        pred.confidence >= 0.6 ? "bg-yellow-950 text-yellow-400 border border-yellow-900" :
                        "bg-zinc-800 text-zinc-400 border border-zinc-700"
                      }`}>
                        {Math.round(pred.confidence * 100)}% confidence
                      </span>
                      <span className="text-xs text-zinc-600 font-mono">{pred.model}</span>
                    </div>
                    <p className="text-xs text-zinc-400 mt-1.5">{pred.explanation}</p>
                    {pred.suggested_actions?.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mt-2">
                        {pred.suggested_actions.map((action: string, i: number) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded bg-zinc-800 text-zinc-400 border border-zinc-700">
                            {action}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <span className="text-xs text-zinc-600 shrink-0">
                    {new Date(pred.created_at).toLocaleString()}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}