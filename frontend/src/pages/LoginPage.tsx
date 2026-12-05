import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Box, Button, Paper, Stack, TextField, Typography } from "@mui/material";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import { api, errorMessage } from "../api";
import { useAuth } from "../auth";
import { ErrorAlert } from "../components/common";

export default function LoginPage() {
  const { user, refresh } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to={user.mustChangePassword ? "/change-password" : "/cas"} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.login(username.trim(), password);
      await refresh();
      navigate(r.user.mustChangePassword ? "/change-password" : "/cas", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box
      sx={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        bgcolor: "background.default",
        px: 2,
      }}
    >
      <Paper sx={{ p: 4, width: "100%", maxWidth: 380 }}>
        <Stack spacing={1} sx={{ alignItems: "center", mb: 3 }}>
          <VerifiedUserIcon color="primary" sx={{ fontSize: 48 }} />
          <Typography variant="h5" style={{ fontWeight: 700 }}>
            CertGiver
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Private certificate authority
          </Typography>
        </Stack>
        <ErrorAlert error={error} />
        <form onSubmit={submit}>
          <Stack spacing={2}>
            <TextField
              label="Username"
              autoFocus
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <TextField
              label="Password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <Button type="submit" variant="contained" size="large" disabled={busy || !username || !password}>
              Log in
            </Button>
          </Stack>
        </form>
      </Paper>
    </Box>
  );
}
