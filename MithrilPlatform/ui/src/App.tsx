import { Routes, Route } from "react-router-dom";
import PlatformLayout from "./components/PlatformLayout";
import ProductHub from "./pages/ProductHub";
import AlertFeed from "./pages/AlertFeed";
import Predictions from "./pages/Predictions";
import OrgSettings from "./pages/OrgSettings";
import ProductDashboard from "./pages/ProductDashboard";

export default function App() {
  return (
    <Routes>
      <Route element={<PlatformLayout />}>
        <Route path="/" element={<ProductHub />} />
        <Route path="/alerts" element={<AlertFeed />} />
        <Route path="/predictions" element={<Predictions />} />
        <Route path="/settings" element={<OrgSettings />} />
        <Route path="/products/:productId" element={<ProductDashboard />} />
      </Route>
    </Routes>
  );
}
