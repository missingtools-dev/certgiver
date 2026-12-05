import { Alert, Button, Stack, TextField } from "@mui/material";
import { checkPemKey, familyError } from "../keycheck";
import UploadFileIcon from "@mui/icons-material/UploadFile";

/** Multiline PEM textarea with "load from file" helper (file is read locally in the browser). */
export default function PemField({
  label,
  value,
  onChange,
  required,
  helperText,
  rows = 6,
  keyCheck,
  issuerKeyType,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  required?: boolean;
  helperText?: string;
  rows?: number;
  /** Warn as soon as a pasted key/CSR uses an insecure or unsupported key type. */
  keyCheck?: boolean;
  /** With keyCheck: the signing CA's key type, to warn about mixing post-quantum and classic keys. */
  issuerKeyType?: string;
}) {
  const check = keyCheck ? checkPemKey(value) : ({ status: "none" } as const);
  const mix = check.status === "ok" ? familyError(issuerKeyType, check.keyType) : null;
  const load = (f: File | undefined) => {
    if (!f) return;
    f.text().then(onChange);
  };
  return (
    <Stack spacing={0.5}>
      <TextField
        label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        required={required}
        multiline
        minRows={rows}
        maxRows={16}
        helperText={helperText}
        placeholder="-----BEGIN ...-----"
        slotProps={{
          htmlInput: {
            spellCheck: false,
            autoComplete: "off",
            style: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 12 },
          },
        }}
      />
      <Button component="label" size="small" startIcon={<UploadFileIcon />} sx={{ alignSelf: "flex-start" }}>
        Load from file
        <input
          type="file"
          hidden
          accept=".pem,.key,.crt,.cer,.csr,.txt"
          onChange={(e) => {
            load(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
      </Button>
      {(check.status === "weak" || check.status === "unsupported") && (
        <Alert severity="error" data-testid="key-warning">
          {check.message}
        </Alert>
      )}
      {mix && (
        <Alert severity="error" data-testid="key-warning">
          {mix}
        </Alert>
      )}
    </Stack>
  );
}
