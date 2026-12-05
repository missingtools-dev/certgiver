import { useCallback, useEffect, useState } from "react";
import {
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  IconButton,
  InputLabel,
  ListItemIcon,
  Menu,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import MoreVertIcon from "@mui/icons-material/MoreVert";
import PasswordIcon from "@mui/icons-material/Password";
import BlockIcon from "@mui/icons-material/Block";
import CheckCircleIcon from "@mui/icons-material/CheckCircle";
import DeleteIcon from "@mui/icons-material/Delete";
import { api, errorMessage, type Role, type User } from "../api";
import { useAuth } from "../auth";
import { ConfirmDialog, ErrorAlert, PageHeader } from "../components/common";
import { fmtDate } from "../util";

const ROLE_LABEL: Record<Role, string> = { admin: "Admin", cert_manager: "Cert manager" };

function randomPassword(len = 16): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*-_";
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (n) => chars[n % chars.length]).join("");
}

function PasswordInput({
  value,
  onChange,
  minLen,
}: {
  value: string;
  onChange: (v: string) => void;
  minLen: number;
}) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
      <TextField
        label="Initial password"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        error={value.length > 0 && value.length < minLen}
        helperText={`At least ${minLen} characters. The user must change it at first login.`}
        autoComplete="off"
        slotProps={{ htmlInput: { style: { fontFamily: "ui-monospace, monospace" } } }}
      />
      <Button sx={{ whiteSpace: "nowrap", mt: 0.25 }} onClick={() => onChange(randomPassword())}>
        Generate
      </Button>
    </Stack>
  );
}

export default function UsersPage() {
  const { user: me, settings } = useAuth();
  const minLen = settings?.minPasswordLength ?? 12;
  const [users, setUsers] = useState<User[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ el: HTMLElement; user: User } | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newRole, setNewRole] = useState<Role>("cert_manager");
  const [newPw, setNewPw] = useState("");
  const [resetUser, setResetUser] = useState<User | null>(null);
  const [resetPw, setResetPw] = useState("");
  const [deleteUser, setDeleteUser] = useState<User | null>(null);
  const [dialogError, setDialogError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.listUsers().then(setUsers, (e) => setError(errorMessage(e)));
  }, []);
  useEffect(load, [load]);

  const run = async (fn: () => Promise<unknown>, after?: () => void) => {
    setBusy(true);
    setDialogError(null);
    try {
      await fn();
      after?.();
      load();
    } catch (e) {
      setDialogError(errorMessage(e));
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const update = (u: User, patch: { role?: Role; disabled?: boolean }) => {
    setError(null);
    void run(() => api.updateUser(u.id, patch));
  };

  return (
    <>
      <PageHeader
        title="Users"
        subtitle="Admins manage users, CAs and everything else. Cert managers issue certificates under existing CAs."
        actions={
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            onClick={() => {
              setNewName("");
              setNewRole("cert_manager");
              setNewPw(randomPassword());
              setDialogError(null);
              setCreateOpen(true);
            }}
          >
            New user
          </Button>
        }
      />
      <ErrorAlert error={error} />
      {!users && !error && <CircularProgress />}
      {users && (
        <TableContainer component={Paper}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Username</TableCell>
                <TableCell>Role</TableCell>
                <TableCell>Status</TableCell>
                <TableCell sx={{ display: { xs: "none", sm: "table-cell" } }}>Created</TableCell>
                <TableCell align="right" />
              </TableRow>
            </TableHead>
            <TableBody>
              {users.map((u) => {
                const self = u.id === me?.id;
                return (
                  <TableRow key={u.id} hover>
                    <TableCell>
                      <Typography variant="body2" style={{ fontWeight: 600 }}>
                        {u.username}
                        {self && (
                          <Typography component="span" variant="caption" color="text.secondary">
                            {" "}
                            (you)
                          </Typography>
                        )}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ minWidth: 150 }}>
                      {u.isRecovery ? (
                        <Chip size="small" color="warning" label="Recovery admin" />
                      ) : (
                        <Select
                          size="small"
                          variant="standard"
                          value={u.role}
                          disabled={busy || self}
                          onChange={(e) => update(u, { role: e.target.value as Role })}
                        >
                          <MenuItem value="admin">{ROLE_LABEL.admin}</MenuItem>
                          <MenuItem value="cert_manager">{ROLE_LABEL.cert_manager}</MenuItem>
                        </Select>
                      )}
                    </TableCell>
                    <TableCell>
                      <Stack direction="row" spacing={0.5} sx={{ flexWrap: "wrap" }}>
                        {u.disabled ? (
                          <Chip size="small" label="Disabled" />
                        ) : (
                          <Chip size="small" color="success" variant="outlined" label="Active" />
                        )}
                        {u.mustChangePassword && <Chip size="small" variant="outlined" label="Must change password" />}
                      </Stack>
                    </TableCell>
                    <TableCell sx={{ display: { xs: "none", sm: "table-cell" } }}>{fmtDate(u.createdAt)}</TableCell>
                    <TableCell align="right">
                      {!u.isRecovery && (
                        <IconButton size="small" onClick={(e) => setMenu({ el: e.currentTarget, user: u })}>
                          <MoreVertIcon fontSize="small" />
                        </IconButton>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </TableContainer>
      )}

      <Menu anchorEl={menu?.el} open={!!menu} onClose={() => setMenu(null)}>
        <MenuItem
          onClick={() => {
            setResetUser(menu!.user);
            setResetPw(randomPassword());
            setDialogError(null);
            setMenu(null);
          }}
        >
          <ListItemIcon>
            <PasswordIcon fontSize="small" />
          </ListItemIcon>
          Reset password
        </MenuItem>
        {menu && menu.user.id !== me?.id && (
          <MenuItem
            onClick={() => {
              update(menu.user, { disabled: !menu.user.disabled });
              setMenu(null);
            }}
          >
            <ListItemIcon>
              {menu.user.disabled ? <CheckCircleIcon fontSize="small" /> : <BlockIcon fontSize="small" />}
            </ListItemIcon>
            {menu.user.disabled ? "Enable" : "Disable"}
          </MenuItem>
        )}
        {menu && menu.user.id !== me?.id && (
          <MenuItem
            sx={{ color: "error.main" }}
            onClick={() => {
              setDeleteUser(menu.user);
              setMenu(null);
            }}
          >
            <ListItemIcon>
              <DeleteIcon fontSize="small" color="error" />
            </ListItemIcon>
            Delete
          </MenuItem>
        )}
      </Menu>

      {/* Create */}
      <Dialog open={createOpen} onClose={() => !busy && setCreateOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle>New user</DialogTitle>
        <DialogContent>
          <ErrorAlert error={dialogError} />
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField label="Username" autoFocus value={newName} onChange={(e) => setNewName(e.target.value)} />
            <FormControl size="small" fullWidth>
              <InputLabel>Role</InputLabel>
              <Select label="Role" value={newRole} onChange={(e) => setNewRole(e.target.value as Role)}>
                <MenuItem value="cert_manager">{ROLE_LABEL.cert_manager}</MenuItem>
                <MenuItem value="admin">{ROLE_LABEL.admin}</MenuItem>
              </Select>
            </FormControl>
            <PasswordInput value={newPw} onChange={setNewPw} minLen={minLen} />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCreateOpen(false)} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="contained"
            disabled={busy || !newName.trim() || newPw.length < minLen}
            onClick={() =>
              run(
                () => api.createUser(newName.trim(), newPw, newRole),
                () => {
                  setCreateOpen(false);
                  setError(null);
                },
              )
            }
          >
            Create
          </Button>
        </DialogActions>
      </Dialog>

      {/* Reset password */}
      <Dialog open={!!resetUser} onClose={() => !busy && setResetUser(null)} maxWidth="xs" fullWidth>
        <DialogTitle>Reset password for {resetUser?.username}</DialogTitle>
        <DialogContent>
          <ErrorAlert error={dialogError} />
          <Stack sx={{ mt: 1 }}>
            <PasswordInput value={resetPw} onChange={setResetPw} minLen={minLen} />
          </Stack>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            Give this password to the user through a secure channel.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setResetUser(null)} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="contained"
            disabled={busy || resetPw.length < minLen}
            onClick={() =>
              run(
                () => api.resetPassword(resetUser!.id, resetPw),
                () => {
                  setResetUser(null);
                  setError(null);
                },
              )
            }
          >
            Reset password
          </Button>
        </DialogActions>
      </Dialog>

      <ConfirmDialog
        open={!!deleteUser}
        title={`Delete user ${deleteUser?.username}?`}
        danger
        confirmLabel="Delete"
        busy={busy}
        onClose={() => setDeleteUser(null)}
        onConfirm={() => run(() => api.deleteUser(deleteUser!.id), () => setDeleteUser(null))}
      >
        This user will no longer be able to log in. Certificates they issued are not affected.
      </ConfirmDialog>
    </>
  );
}
