import { useState, type ReactNode } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import type { CertStatus, KeyType, Subject } from "../api";
import { daysUntil } from "../util";

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <Stack
      direction={{ xs: "column", sm: "row" }}
      spacing={2}
      sx={{ mb: 3, alignItems: { sm: "center" }, justifyContent: "space-between" }}
    >
      <Box sx={{ minWidth: 0 }}>
        <Typography variant="h5" style={{ fontWeight: 700 }} sx={{ wordBreak: "break-word" }}>
          {title}
        </Typography>
        {subtitle && (
          <Typography color="text.secondary" variant="body2" sx={{ wordBreak: "break-word" }}>
            {subtitle}
          </Typography>
        )}
      </Box>
      {actions && (
        <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", rowGap: 1 }}>
          {actions}
        </Stack>
      )}
    </Stack>
  );
}

export function ErrorAlert({ error }: { error: string | null | undefined }) {
  if (!error) return null;
  return (
    <Alert severity="error" sx={{ mb: 2 }}>
      {error}
    </Alert>
  );
}

export function StatusChip({ status, notAfter }: { status: CertStatus; notAfter?: string }) {
  if (status === "revoked") return <Chip size="small" color="error" label="Revoked" />;
  if (status === "expired") return <Chip size="small" label="Expired" />;
  if (notAfter && daysUntil(notAfter) <= 30)
    return <Chip size="small" color="warning" label={`Expires in ${Math.max(0, daysUntil(notAfter))}d`} />;
  return <Chip size="small" color="success" label="Valid" />;
}

export function ExpiryText({ notAfter }: { notAfter: string }) {
  const d = daysUntil(notAfter);
  const color = d < 0 ? "error.main" : d <= 30 ? "warning.main" : "text.primary";
  return (
    <Typography component="span" variant="body2" sx={{ color }}>
      {new Date(notAfter).toLocaleDateString()}
      <Typography component="span" variant="caption" color="text.secondary">
        {" "}
        ({d < 0 ? "expired" : `${d} days`})
      </Typography>
    </Typography>
  );
}

/** Two-column definition list. */
export function InfoGrid({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: { xs: "1fr", sm: "180px 1fr" },
        columnGap: 2,
        rowGap: { xs: 0.25, sm: 1 },
      }}
    >
      {rows.map(([k, v]) => (
        <Box key={k} sx={{ display: "contents" }}>
          <Typography variant="body2" color="text.secondary" sx={{ mt: { xs: 1, sm: 0 } }}>
            {k}
          </Typography>
          <Box sx={{ fontSize: 14, wordBreak: "break-all" }}>{v ?? "–"}</Box>
        </Box>
      ))}
    </Box>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return (
    <Box component="span" sx={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 13 }}>
      {children}
    </Box>
  );
}

export function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel = "Confirm",
  danger,
  requireText,
  busy,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  /** If set, the user must type this exact text to enable the confirm button. */
  requireText?: string;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const ok = !requireText || typed === requireText;
  return (
    <Dialog
      open={open}
      onClose={busy ? undefined : onClose}
      maxWidth="sm"
      fullWidth
      slotProps={{ transition: { onExited: () => setTyped("") } }}
    >
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Box sx={{ mb: requireText ? 2 : 0 }}>{children}</Box>
        {requireText && (
          <>
            <DialogContentText sx={{ mb: 1 }}>
              Type <b>{requireText}</b> to confirm.
            </DialogContentText>
            <TextField autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} />
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>
          Cancel
        </Button>
        <Button
          variant="contained"
          color={danger ? "error" : "primary"}
          disabled={!ok || busy}
          onClick={onConfirm}
        >
          {confirmLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

export function KeyTypeSelect({
  value,
  onChange,
  options,
  label = "Key type",
}: {
  value: KeyType;
  onChange: (k: KeyType) => void;
  options: KeyType[];
  label?: string;
}) {
  return (
    <FormControl size="small" fullWidth>
      <InputLabel>{label}</InputLabel>
      <Select label={label} value={value} onChange={(e) => onChange(e.target.value as KeyType)}>
        {options.map((k) => (
          <MenuItem key={k} value={k}>
            {keyTypeLabel(k)}
          </MenuItem>
        ))}
      </Select>
      {value.startsWith("ML-DSA-") && (
        <Alert severity="info" sx={{ mt: 1 }} data-testid="pq-note">
          Post-quantum ML-DSA certificates are not yet accepted by most browsers and TLS clients; they work only where
          both sides support ML-DSA (e.g. OpenSSL 3.5 or later). A post-quantum CA can only sign ML-DSA keys. PKCS#12
          bundles with ML-DSA keys can only be read by recent tools.
        </Alert>
      )}
    </FormControl>
  );
}

export function keyTypeLabel(k: string): string {
  switch (k) {
    case "EC-P256":
      return "ECDSA P-256";
    case "EC-P384":
      return "ECDSA P-384";
    case "EC-P521":
      return "ECDSA P-521";
    case "RSA-3072":
      return "RSA 3072";
    case "RSA-4096":
      return "RSA 4096";
    case "ML-DSA-87":
      return "ML-DSA-87 (post-quantum)";
    default:
      return k;
  }
}

/** Key type label, with an "insecure" badge for algorithms that are no longer accepted. */
export function KeyTypeText({ keyType, weak }: { keyType: string; weak: boolean }) {
  return (
    <Box component="span" sx={{ display: "inline-flex", flexWrap: "wrap", alignItems: "center", columnGap: 1, rowGap: 0.5 }}>
      <span>{keyTypeLabel(keyType)}</span>
      {weak && (
        <Chip
          size="small"
          color="error"
          label="Insecure – deprecated"
          title="This algorithm is no longer considered secure. Existing items keep working, but it cannot be used for anything new."
        />
      )}
    </Box>
  );
}

export const DEFAULT_KEY_TYPES: KeyType[] = ["EC-P384", "RSA-3072", "RSA-4096", "ML-DSA-87"];

export function SubjectFields({
  value,
  onChange,
  cnHelp,
}: {
  value: Subject;
  onChange: (s: Subject) => void;
  cnHelp?: string;
}) {
  const set = (k: keyof Subject) => (e: React.ChangeEvent<HTMLInputElement>) =>
    onChange({ ...value, [k]: e.target.value });
  return (
    <Box
      sx={{
        display: "grid",
        gap: 2,
        gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" },
      }}
    >
      <Box sx={{ gridColumn: "1 / -1" }}>
        <TextField
          label="Common Name (CN)"
          required
          value={value.commonName}
          onChange={set("commonName")}
          helperText={cnHelp}
        />
      </Box>
      <TextField label="Organisation (O)" value={value.organization ?? ""} onChange={set("organization")} />
      <TextField
        label="Organisational unit (OU)"
        value={value.organizationalUnit ?? ""}
        onChange={set("organizationalUnit")}
      />
      <TextField
        label="Country (C)"
        value={value.country ?? ""}
        onChange={(e) => onChange({ ...value, country: e.target.value.toUpperCase().slice(0, 2) })}
        helperText="Two-letter ISO code, e.g. GB"
      />
      <TextField label="State / province (ST)" value={value.state ?? ""} onChange={set("state")} />
      <TextField label="Locality (L)" value={value.locality ?? ""} onChange={set("locality")} />
      <TextField label="E-mail" type="email" value={value.email ?? ""} onChange={set("email")} />
    </Box>
  );
}

/** Removes empty optional fields so the backend receives a clean subject. */
export function cleanSubject(s: Subject): Subject {
  const out: Subject = { commonName: s.commonName.trim() };
  (["organization", "organizationalUnit", "country", "state", "locality", "email"] as const).forEach((k) => {
    const v = s[k]?.trim();
    if (v) out[k] = v;
  });
  return out;
}

export function Section({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <Box sx={{ mb: 3 }}>
      <Stack direction="row" sx={{ alignItems: "center", justifyContent: "space-between", mb: 1 }}>
        <Typography variant="subtitle1" style={{ fontWeight: 700 }}>
          {title}
        </Typography>
        {action}
      </Stack>
      {children}
    </Box>
  );
}
