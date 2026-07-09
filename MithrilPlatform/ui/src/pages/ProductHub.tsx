import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowRight, AlertTriangle, Shield, Scan, Eye, Lock, Server } from "lucide-react";

const PRODUCT_ICONS: Record<string, React.ElementType> = {
  redflag: AlertTriangle,
  threatscan: Scan,
  sentinel: Server,
  stealthroute: Eye,
  ghostout: Shield,
  codehunter: Scan,
  argus: AlertTriangle,
  warden: Shield,
  ciphergate: Lock,
  passkeyvault: Lock,
  irongate: Lock,
};

const TIER_COLORS: Record<string, string> = {
  free: "border-zinc-700 bg-zinc-900",
  plus: "border-blue-800 bg-blue-950",
};

export default function ProductHub() {
  const { data: products = [] } = useQuery({
    queryKey: ["products"],
    queryFn: async () => {
      const r = await fetch("/api/products");
      return r.json();
    },
  });

  return (
    <div className="p-8">
      <div className="mb-6">
        <h1 className="text-2xl font-bold">Product Hub</h1>
        <p className="text-zinc-400 text-sm mt-1">
          Your MITHRIL security suite — all products in one place.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {products.map((product: any) => {
          const Icon = PRODUCT_ICONS[product.product_id] ?? Shield;
          const tierColor = TIER_COLORS[product.tier] ?? TIER_COLORS.free;
          return (
            <Link
              key={product.product_id}
              to={`/products/${product.product_id}`}
              className={`flex flex-col p-5 rounded-lg border ${tierColor} hover:border-blue-600 transition-colors group`}
            >
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  <div className="w-9 h-9 rounded bg-zinc-800 flex items-center justify-center">
                    <Icon className="w-5 h-5 text-blue-400" />
                  </div>
                  <div>
                    <div className="font-semibold text-sm">{product.name}</div>
                    <div className="text-xs text-zinc-500 capitalize">{product.tier}</div>
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-zinc-600 group-hover:text-blue-400 transition-colors" />
              </div>
              <p className="mt-3 text-xs text-zinc-400 leading-relaxed">
                {product.description}
              </p>
            </Link>
          );
        })}
      </div>
    </div>
  );
}
