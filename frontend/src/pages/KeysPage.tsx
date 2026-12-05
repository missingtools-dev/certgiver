import { useCallback, useEffect, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  IconButton,
  Link,
  Paper,
  Radio,
  RadioGroup,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import DownloadIcon from "@mui/icons-material/Download";
import { api, errorMessage, type KeyRecord, type KeySpec, type KeyType } from "../api";
import { useAuth } from "../auth";
import {
  ConfirmDialog,
  DEFAULT_KEY_TYPES,
  ErrorAlert,
  KeyTypeSelect,
  Mono,
  PageHeader,
  KeyTypeText,
} from "../components/common";
import PemField from "../components/PemField";
import IssueResultDialog, { type IssueResultData } from "../components/IssueResultDialog";
import { fmtDate } from "../util";

function UsageList({ k }: { k: KeyRecord }) {
  if (k.usage.length === 0)
    return (
      <Typography variant="body2" color="text.secondary">
        Unused
      </Typography>
    );
  return (
    <Stack spacing={0.25}>
      {k.usage.map((u, i) => (
        <Link
          key={i}
          component={RouterLink}
          variant="body2"
          underline="hover"
          to={
            u.kind === "ca" || !u.serial
              ? `/cas/${encodeURIComponent(u.caId)}`
              : `/cas/${encodeURIComponent(u.caId)}/certs/${encodeURIComponent(u.serial)}`
          }
        >
          {u.kind === "ca" ? "CA: " : ""}
          {u.label}
        </Link>
      ))}
    </Stack>
  );
}

export default function KeysPage() {
  const { isAdmin, settings } = useAuth();
  const [keys, setKeys] = useState<KeyRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [toDelete, setToDelete] = useState<KeyRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  // add dialog
  const [addOpen, setAddOpen] = useState(false);
  const [src, setSrc] = useState<"generate" | "paste">("generate");
  const [keyType, setKeyType] = useState<KeyType>("EC-P384");
  const [name, setName] = useState("");
  const [pem, setPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [addError, setAddError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [result, setResult] = useState<IssueResultData | null>(null);

  const keyTypes = settings?.keyTypes?.length ? settings.keyTypes : DEFAULT_KEY_TYPES;
  const canDownload = isAdmin && settings?.privateKeyDownloads === "ADMIN_ONLY";

  const load = useCallback(() => {
    api.listKeys().then(setKeys, (e) => setError(errorMessage(e)));
  }, []);
  useEffect(load, [load]);

  const openAdd = () => {
    setSrc("generate");
    setName("");
    setPem("");
    setPassphrase("");
    setAddError(null);
    setAddOpen(true);
  };

  const doAdd = async () => {
    setAdding(true);
    setAddError(null);
    const spec: KeySpec =
      src === "generate"
        ? { source: "generate", keyType, ...(name.trim() ? { name: name.trim() } : {}) }
        : { source: "paste", pem, ...(passphrase ? { passphrase } : {}), ...(name.trim() ? { name: name.trim() } : {}) };
    try {
      const r = await api.createKey(spec);
      setAddOpen(false);
      load();
      if (r.privateKeyPem) {
        setResult({ title: `Key "${r.key.name}" generated`, name: r.key.name, privateKeyPem: r.privateKeyPem });
      }
    } catch (e) {
      setAddError(errorMessage(e));
    } finally {
      setAdding(false);
    }
  };

  const doDelete = async () => {
    if (!toDelete) return;
    setDeleting(true);
    try {
      await api.deleteKey(toDelete.id);
      setToDelete(null);
      load();
    } catch (e) {
      setError(errorMessage(e));
      setToDelete(null);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Private keys"
        subtitle="Stored keys and where they are used. Keys in use cannot be deleted."
        actions={
          <Button variant="contained" startIcon={<AddIcon />} onClick={openAdd}>
            Add key
          </Button>
        }
      />
      <ErrorAlert error={error} />
      {canDownload && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          Private key downloads for admins are <b>enabled</b> on this server (<code>PRIVATE_KEY_DOWNLOADS=ADMIN_ONLY</code>).
          Disable it again when no longer needed.
        </Alert>
      )}
      {!keys && !error && <CircularProgress />}
      {keys && keys.length === 0 && (
        <Typography color="text.secondary">No keys stored yet.</Typography>
      )}
      {keys && keys.length > 0 && (
        <TableContainer component={Paper}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Source</TableCell>
                <TableCell>Used by</TableCell>
                <TableCell sx={{ display: { xs: "none", md: "table-cell" } }}>Created</TableCell>
                <TableCell align="right" />
              </TableRow>
            </TableHead>
            <TableBody>
              {[...keys]
                .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
                .map((k) => (
                  <TableRow key={k.id} hover>
                    <TableCell>
                      <Typography variant="body2" style={{ fontWeight: 600 }} sx={{ wordBreak: "break-all" }}>
                        {k.name}
                      </Typography>
                      <Tooltip title="SHA-256 of the public key (SPKI)">
                        <Typography variant="caption" color="text.secondary" component="div" noWrap sx={{ maxWidth: 220 }}>
                          <Mono>{k.fingerprint}</Mono>
                        </Typography>
                      </Tooltip>
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <KeyTypeText keyType={k.keyType} weak={k.weakKey} />
                    </TableCell>
                    <TableCell>
                      <Chip
                        size="small"
                        variant="outlined"
                        color={k.source === "generated" ? "primary" : "secondary"}
                        label={k.source === "generated" ? "Generated" : "Provided"}
                      />
                    </TableCell>
                    <TableCell>
                      <UsageList k={k} />
                    </TableCell>
                    <TableCell sx={{ display: { xs: "none", md: "table-cell" }, whiteSpace: "nowrap" }}>
                      <Typography variant="body2">{fmtDate(k.createdAt)}</Typography>
                      <Typography variant="caption" color="text.secondary">
                        {k.createdBy}
                      </Typography>
                    </TableCell>
                    <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>
                      {canDownload && (
                        <Tooltip title="Download decrypted private key (PEM)">
                          <IconButton size="small" href={api.keyDownloadUrl(k.id)}>
                            <DownloadIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      )}
                      {isAdmin && (
                        <Tooltip title={k.deletable ? "Delete key" : "Key is in use and cannot be deleted"}>
                          <span>
                            <IconButton
                              size="small"
                              color="error"
                              disabled={!k.deletable}
                              onClick={() => setToDelete(k)}
                            >
                              <DeleteIcon fontSize="small" />
                            </IconButton>
                          </span>
                        </Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}

      <Dialog open={addOpen} onClose={() => !adding && setAddOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Add private key</DialogTitle>
        <DialogContent>
          <ErrorAlert error={addError} />
          <RadioGroup row value={src} onChange={(e) => setSrc(e.target.value as "generate" | "paste")}>
            <FormControlLabel value="generate" control={<Radio />} label="Generate" />
            <FormControlLabel value="paste" control={<Radio />} label="Paste existing key" />
          </RadioGroup>
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField label="Name" value={name} onChange={(e) => setName(e.target.value)} helperText="Optional label" />
            {src === "generate" ? (
              <>
                <KeyTypeSelect value={keyType} onChange={setKeyType} options={keyTypes} />
                <Typography variant="body2" color="text.secondary">
                  The generated key is offered for download once, right after it is created.
                </Typography>
              </>
            ) : (
              <>
                <PemField label="Private key (PEM)" value={pem} onChange={setPem} required keyCheck />
                <TextField
                  label="Key passphrase (if encrypted)"
                  type="password"
                  autoComplete="off"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
              </>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAddOpen(false)} disabled={adding}>
            Cancel
          </Button>
          <Button variant="contained" onClick={doAdd} disabled={adding || (src === "paste" && !pem.trim())}>
            {adding ? "Saving…" : src === "generate" ? "Generate" : "Save"}
          </Button>
        </DialogActions>
      </Dialog>

      <ConfirmDialog
        open={!!toDelete}
        title="Delete private key?"
        danger
        confirmLabel="Delete"
        busy={deleting}
        onClose={() => setToDelete(null)}
        onConfirm={doDelete}
      >
        <Box>
          The key <b>{toDelete?.name}</b> will be permanently deleted from storage. This cannot be undone.
        </Box>
      </ConfirmDialog>

      <IssueResultDialog result={result} onClose={() => setResult(null)} />
    </>
  );
}
