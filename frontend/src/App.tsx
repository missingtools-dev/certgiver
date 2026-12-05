import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Box, CircularProgress } from "@mui/material";
import { useAuth } from "./auth";
import Layout from "./components/Layout";
import LoginPage from "./pages/LoginPage";
import ChangePasswordPage from "./pages/ChangePasswordPage";
import CAListPage from "./pages/CAListPage";
import CADetailPage from "./pages/CADetailPage";
import CreateCAPage from "./pages/CreateCAPage";
import ImportCAPage from "./pages/ImportCAPage";
import IssueCertPage from "./pages/IssueCertPage";
import CertListPage from "./pages/CertListPage";
import CertDetailPage from "./pages/CertDetailPage";
import KeysPage from "./pages/KeysPage";
import UsersPage from "./pages/UsersPage";

function Loading() {
  return (
    <Box sx={{ display: "flex", justifyContent: "center", mt: 12 }}>
      <CircularProgress />
    </Box>
  );
}

function RequireAuth({ children, admin }: { children: ReactNode; admin?: boolean }) {
  const { user, loading, isAdmin } = useAuth();
  if (loading) return <Loading />;
  if (!user) return <Navigate to="/login" replace />;
  if (user.mustChangePassword) return <Navigate to="/change-password" replace />;
  if (admin && !isAdmin) return <Navigate to="/cas" replace />;
  return <>{children}</>;
}

export default function App() {
  const { user, loading } = useAuth();
  if (loading) return <Loading />;

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/change-password"
        element={user ? <ChangePasswordPage /> : <Navigate to="/login" replace />}
      />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<Navigate to="/cas" replace />} />
        <Route path="/cas" element={<CAListPage />} />
        <Route
          path="/cas/new"
          element={
            <RequireAuth admin>
              <CreateCAPage />
            </RequireAuth>
          }
        />
        <Route
          path="/cas/import"
          element={
            <RequireAuth admin>
              <ImportCAPage />
            </RequireAuth>
          }
        />
        <Route path="/cas/:id" element={<CADetailPage />} />
        <Route path="/cas/:caId/certs/:serial" element={<CertDetailPage />} />
        <Route path="/certs" element={<CertListPage />} />
        <Route path="/certs/new" element={<IssueCertPage />} />
        <Route path="/keys" element={<KeysPage />} />
        <Route
          path="/users"
          element={
            <RequireAuth admin>
              <UsersPage />
            </RequireAuth>
          }
        />
        <Route path="*" element={<Navigate to="/cas" replace />} />
      </Route>
    </Routes>
  );
}
