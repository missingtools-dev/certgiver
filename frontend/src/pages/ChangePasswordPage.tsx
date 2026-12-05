import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Alert, Box, Button, Paper, Stack, TextField, Typography } from "@mui/material";
import { api, errorMessage } from "../api";
import { useAuth } from "../auth";
import { ErrorAlert } from "../components/common";

export default function ChangePasswordPage() {
  const { user, settings, setUser, logout } = useAuth();
  const navigate = useNavigate();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const minLen = settings?.minPasswordLength ?? 12;
  const forced = !!user?.mustChangePassword;

  const tooShort = next.length > 0 && next.length < minLen;
  const mismatch = confirm.length > 0 && next !== confirm;
  const sameAsOld = next.length > 0 && next === current;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.changePassword(current, next);
      setUser(r.user);
      navigate("/cas", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box
      sx={{
        minHeight: forced ? "100vh" : undefined,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        bgcolor: "background.default",
        px: 2,
        py: 4,
      }}
    >
      <Paper sx={{ p: 4, width: "100%", maxWidth: 420 }}>
        <Typography variant="h5" style={{ fontWeight: 700 }} gutterBottom>
          Change password
        </Typography>
        {forced && (
          <Alert severity="info" sx={{ mb: 2 }}>
            You must set a new password before continuing.
          </Alert>
        )}
        <ErrorAlert error={error} />
        <form onSubmit={submit}>
          <Stack spacing={2}>
            <input type="text" name="username" autoComplete="username" value={user?.username ?? ""} hidden readOnly />
            <TextField
              label="Current password"
              type="password"
              autoComplete="current-password"
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              autoFocus
            />
            <TextField
              label="New password"
              type="password"
              autoComplete="new-password"
              value={next}
              onChange={(e) => setNext(e.target.value)}
              error={tooShort || sameAsOld}
              helperText={
                sameAsOld ? "Must differ from the current password" : `At least ${minLen} characters`
              }
            />
            <TextField
              label="Confirm new password"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              error={mismatch}
              helperText={mismatch ? "Passwords do not match" : " "}
            />
            <Button
              type="submit"
              variant="contained"
              disabled={busy || !current || next.length < minLen || next !== confirm || sameAsOld}
            >
              Change password
            </Button>
            {forced ? (
              <Button
                onClick={async () => {
                  await logout();
                  navigate("/login", { replace: true });
                }}
              >
                Log out
              </Button>
            ) : (
              <Button onClick={() => navigate(-1)}>Cancel</Button>
            )}
          </Stack>
        </form>
      </Paper>
    </Box>
  );
}
