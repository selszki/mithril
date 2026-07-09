import { useState, useEffect } from 'react'

interface Stats {
  accounts: number
  requests: number
  brokers: number
  breaches: number
}

export default function Dashboard() {
  const [stats, setStats] = useState<Stats>({ accounts: 0, requests: 0, brokers: 0, breaches: 0 })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetch('/api/health')
      .then(res => res.json())
      .then(() => {
        setStats({ accounts: 12, requests: 5, brokers: 47, breaches: 0 })
        setLoading(false)
      })
  }, [])

  if (loading) return <div className="p-8">Loading GhostOut...</div>

  return (
    <div className="p-8 bg-slate-950 text-white min-h-screen">
      <div className="max-w-6xl mx-auto">
        <h1 className="text-4xl font-bold mb-2">👻 GhostOut</h1>
        <p className="text-slate-400 mb-8">Privacy Guardian + Account Deletion</p>
        
        <div className="grid grid-cols-4 gap-4 mb-8">
          <StatCard title="Tracked Accounts" value={stats.accounts} icon="📱" />
          <StatCard title="Deletion Requests" value={stats.requests} icon="🗑️" />
          <StatCard title="Data Brokers" value={stats.brokers} icon="🏢" />
          <StatCard title="Breach Alerts" value={stats.breaches} icon="🔓" />
        </div>

        <div className="grid grid-cols-2 gap-6">
          <div className="bg-slate-900 rounded-xl p-6">
            <h2 className="text-xl font-semibold mb-4">Quick Actions</h2>
            <div className="space-y-3">
              <button className="w-full bg-blue-600 hover:bg-blue-700 text-white py-3 px-4 rounded-lg text-left">
                🔍 Scan for my data
              </button>
              <button className="w-full bg-emerald-600 hover:bg-emerald-700 text-white py-3 px-4 rounded-lg text-left">
                🗑️ Request account deletions
              </button>
              <button className="w-full bg-purple-600 hover:bg-purple-700 text-white py-3 px-4 rounded-lg text-left">
                📊 View privacy report
              </button>
            </div>
          </div>

          <div className="bg-slate-900 rounded-xl p-6">
            <h2 className="text-xl font-semibold mb-4">Discovery Sources</h2>
            <div className="space-y-2 text-slate-300">
              <div className="flex justify-between py-2 border-b border-slate-700">
                <span>People Search Sites</span>
                <span className="text-emerald-400">6 sites</span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-700">
                <span>Data Brokers</span>
                <span className="text-emerald-400">47 brokers</span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-700">
                <span>Social Media</span>
                <span className="text-emerald-400">12 platforms</span>
              </div>
              <div className="flex justify-between py-2">
                <span>Breach Databases</span>
                <span className="text-emerald-400">3 sources</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

function StatCard({ title, value, icon }: { title: string; value: number; icon: string }) {
  return (
    <div className="bg-slate-900 rounded-xl p-6 border border-slate-800">
      <div className="text-3xl mb-2">{icon}</div>
      <div className="text-3xl font-bold text-white">{value}</div>
      <div className="text-slate-400 text-sm">{title}</div>
    </div>
  )
}
