export default function OrgSettings() {
  return (
    <div className="p-8 max-w-2xl">
      <h1 className="text-2xl font-bold mb-6">Organization Settings</h1>
      <div className="space-y-6">
        <div className="p-5 rounded-lg bg-zinc-900 border border-zinc-800">
          <h2 className="font-semibold mb-1">Current Plan</h2>
          <p className="text-sm text-zinc-400 mb-3">Free tier — access to RedFlag, ThreatScan, Sentinel, StealthRoute.</p>
          <button className="px-4 py-2 rounded bg-blue-600 text-sm hover:bg-blue-500 transition-colors">
            Upgrade to Plus
          </button>
        </div>
        <div className="p-5 rounded-lg bg-zinc-900 border border-zinc-800">
          <h2 className="font-semibold mb-1">Billing</h2>
          <p className="text-sm text-zinc-400">No invoices yet.</p>
        </div>
        <div className="p-5 rounded-lg bg-zinc-900 border border-zinc-800">
          <h2 className="font-semibold mb-1">Self-Hosted Updates</h2>
          <p className="text-sm text-zinc-400 mb-3">Update channel: managed (pulls from cloud.mithril.security)</p>
          <div className="flex gap-2">
            <button className="px-3 py-1.5 rounded border border-zinc-700 text-sm hover:bg-zinc-800 transition-colors">
              Check for Updates
            </button>
            <button className="px-3 py-1.5 rounded border border-zinc-700 text-sm text-zinc-500 hover:bg-zinc-800 transition-colors">
              Pin Version
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
