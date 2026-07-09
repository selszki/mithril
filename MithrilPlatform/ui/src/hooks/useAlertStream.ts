import { useEffect, useRef, useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";

/**
 * useAlertStream — subscribes to MITHRIL's SSE alert stream and
 * pushes incoming events into React Query caches for instant UI updates.
 *
 * Reconnects automatically on disconnect.
 */
export function useAlertStream() {
  const qc = useQueryClient();
  const esRef = useRef<EventSource | null>(null);
  const retryRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  const connect = useCallback(() => {
    if (!mountedRef.current) return;

    const es = new EventSource("/api/alerts/stream");
    esRef.current = es;

    es.addEventListener("connected", () => {
      console.log("[SSE] connected");
    });

    // Alert — prepend to alert feed list
    es.addEventListener("alert", (e) => {
      try {
        const alert = JSON.parse(e.data);
        qc.setQueryData(["alerts"], (old) => {
          if (!Array.isArray(old)) return [alert];
          // Avoid duplicates (ingest may fire twice)
          if (old.some((a) => a.id === alert.id)) return old;
          return [alert, ...old].slice(0, 100);
        });
        // Invalidate product-specific queries
        qc.invalidateQueries({ queryKey: ["product-alerts", alert.source_product] });
        qc.invalidateQueries({ queryKey: ["product-stats", alert.source_product] });
      } catch {}
    });

    // Incident — prepend to correlated list
    es.addEventListener("incident", (e) => {
      try {
        const incident = JSON.parse(e.data);
        qc.setQueryData(["correlated"], (old) => {
          if (!Array.isArray(old)) return [incident];
          if (old.some((i) => i.id === incident.id)) return old;
          return [incident, ...old].slice(0, 50);
        });
        // Invalidate product-incidents for all involved sources
        const involvedProducts = incident.alert_sources ?? [];
        involvedProducts.forEach((src: string) => {
          qc.invalidateQueries({ queryKey: ["product-incidents", src] });
        });
      } catch {}
    });

    // Prediction — prepend to predictions list
    es.addEventListener("prediction", (e) => {
      try {
        const pred = JSON.parse(e.data);
        qc.setQueryData(["predictions"], (old) => {
          if (!Array.isArray(old)) return [pred];
          if (old.some((p) => p.id === pred.id)) return old;
          return [pred, ...old].slice(0, 50);
        });
      } catch {}
    });

    // Stats update — refresh product stats
    es.addEventListener("stats_update", (e) => {
      try {
        const { source_product } = JSON.parse(e.data);
        if (source_product) {
          qc.invalidateQueries({ queryKey: ["product-stats", source_product] });
        }
      } catch {}
    });

    es.onerror = () => {
      console.warn("[SSE] error — reconnecting in 3s");
      es.close();
      esRef.current = null;
      retryRef.current = setTimeout(connect, 3000);
    };
  }, [qc]);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      if (retryRef.current) clearTimeout(retryRef.current);
      esRef.current?.close();
    };
  }, [connect]);

  return null;
}