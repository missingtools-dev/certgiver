import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import {
  Alert,
  Button,
  FormControl,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  TextField,
} from "@mui/material";
import { api, errorMessage, type CA } from "../api";
import { ErrorAlert, PageHeader, Section } from "../components/common";
import PemField from "../components/PemField";

export default function ImportCAPage() {
  const navigate = useNavigate();
  const [cas, setCas] = useState<CA[]>([]);
  const [cert, setCert] = useState("");
  const [chain, setChain] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [parentId, setParentId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.listCAs().then(setCas, () => undefined);
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.importCA({
        certificatePem: cert,
        ...(chain.trim() ? { chainPem: chain } : {}),
        key: { pem: key, ...(passphrase ? { passphrase } : {}) },
        parentId: parentId || null,
      });
      navigate(`/cas/${r.ca.id}`, { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Import existing CA"
        subtitle="Bring an existing root or intermediate CA (certificate + private key) under management"
      />
      <form onSubmit={submit}>
        <Paper sx={{ p: { xs: 2, sm: 3 } }}>
          <ErrorAlert error={error} />
          <Alert severity="info" sx={{ mb: 3 }}>
            The private key must match the CA certificate. For an intermediate CA, either select its parent CA (if it is
            already managed here) or paste the issuing chain up to the root.
          </Alert>

          <Section title="CA certificate">
            <PemField label="CA certificate (PEM)" value={cert} onChange={setCert} required />
          </Section>

          <Section title="Private key">
            <Stack spacing={2}>
              <PemField label="CA private key (PEM)" value={key} onChange={setKey} required keyCheck />
              <TextField
                label="Key passphrase (if encrypted)"
                type="password"
                autoComplete="off"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </Stack>
          </Section>

          <Section title="Hierarchy (intermediate CAs only)">
            <Stack spacing={2}>
              <FormControl size="small" fullWidth>
                <InputLabel shrink>Parent CA</InputLabel>
                <Select
                  label="Parent CA"
                  displayEmpty
                  notched
                  value={parentId}
                  onChange={(e) => setParentId(e.target.value)}
                >
                  <MenuItem value="">
                    <em>None / not managed here</em>
                  </MenuItem>
                  {cas.map((c) => (
                    <MenuItem key={c.id} value={c.id}>
                      {c.name}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
              <PemField
                label="Issuer chain (PEM, optional)"
                value={chain}
                onChange={setChain}
                rows={4}
                helperText="Issuing CA certificates up to and including the root. Not needed for root CAs."
              />
            </Stack>
          </Section>

          <Stack direction="row" spacing={1} sx={{ justifyContent: "flex-end" }}>
            <Button onClick={() => navigate(-1)}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={busy || !cert.trim() || !key.trim()}>
              {busy ? "Importing…" : "Import CA"}
            </Button>
          </Stack>
        </Paper>
      </form>
    </>
  );
}
