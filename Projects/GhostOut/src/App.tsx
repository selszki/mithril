import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Dashboard from './pages/Dashboard'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/accounts" element={<div className="p-8 text-white">Accounts Page</div>} />
        <Route path="/brokers" element={<div className="p-8 text-white">Brokers Page</div>} />
        <Route path="/settings" element={<div className="p-8 text-white">Settings Page</div>} />
      </Routes>
    </BrowserRouter>
  )
}
