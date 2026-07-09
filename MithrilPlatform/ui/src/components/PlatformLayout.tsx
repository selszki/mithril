import { ReactNode } from "react";
import { Link, Outlet, useLocation } from "react-router-dom";
import { Shield, Bell, Settings, Grid, ChevronRight, Brain } from "lucide-react";
import { useAlertStream } from "../hooks/useAlertStream";

const NAV = [
  { to: "/", label: "Products", Icon: Grid },
  { to: "/alerts", label: "Alerts", Icon: Bell },
  { to: "/predictions", label: "Predictions", Icon: Brain },
  { to: "/settings", label: "Settings", Icon: Settings },
];

export default function PlatformLayout({ children }: { children?: ReactNode }) {
  const loc = useLocation();
  useAlertStream(); // Start SSE subscription for real-time alerts
  return (
    <div className="flex h-screen bg-zinc-950 text-zinc-100">
      {/* Sidebar */}
      <aside className="w-56 flex flex-col border-r border-zinc-800">
        <div className="flex items-center gap-2 px-4 py-5 border-b border-zinc-800">
          <Shield className="w-6 h-6 text-blue-500" />
          <span className="font-bold text-sm tracking-wide">MITHRIL</span>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {NAV.map(({ to, label, Icon }) => (
            <Link
              key={to}
              to={to}
              className={`flex items-center gap-2.5 px-3 py-2 rounded text-sm transition-colors ${
                loc.pathname === to
                  ? "bg-blue-600 text-white"
                  : "text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </Link>
          ))}
        </nav>
        <div className="p-3 border-t border-zinc-800">
          <div className="text-xs text-zinc-500">MITHRIL Platform v1.0</div>
          <div className="flex items-center gap-1.5 mt-1">
            <span className="w-1.5 h-1.5 rounded-full bg-green-500 animate-pulse" />
            <span className="text-xs text-zinc-600">Live</span>
          </div>
        </div>
      </aside>

      {/* Main */}
      <main className="flex-1 flex flex-col overflow-hidden">
        <header className="flex items-center justify-between px-6 py-4 border-b border-zinc-800 bg-zinc-900">
          <div className="text-sm text-zinc-400">
            <span className="text-zinc-600">MITHRIL</span>
            <ChevronRight className="inline w-3 h-3 mx-1" />
            <span>{loc.pathname === "/" ? "Products" : loc.pathname.slice(1)}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs px-2 py-1 rounded bg-green-900 text-green-400 border border-green-800">
              All systems operational
            </span>
          </div>
        </header>
        <div className="flex-1 overflow-auto">
          {children ?? <Outlet />}
        </div>
      </main>
    </div>
  );
}
