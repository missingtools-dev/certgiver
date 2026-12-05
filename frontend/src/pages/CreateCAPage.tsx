import { useEffect, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Paper,
  Radio,
  RadioGroup,
  Select,
  Stack,
  TextField,
} from "@mui/material";
import { api, errorMessage, type CA, type KeySpec, type KeyType, type Subject } from "../api";
import { useAuth } from "../auth";
import {
  DEFAULT_KEY_TYPES,
  ErrorAlert,
  KeyTypeSelect,
  PageHeader,
  Section,
  SubjectFields,
  cleanSubject,
} from "../components/common";
import { isPostQuantum, keyTypesFor } from "../keycheck";
import PemField from "../components/PemField";
import IssueResultDialog, { type IssueResultData } from "../components/IssueResultDialog";
import { daysUntil, fmtDate } from "../util";

export default function CreateCAPage() {
  const { settings } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [cas, setCas] = useState<CA[]>([]);
  const [parentId, setParentId] = useState<string>(params.get("parent") ?? "");
  const [subject, setSubject] = useState<Subject>({ commonName: "" });
  const [days, setDays] = useState<number>(params.get("parent") ? 1825 : 3650);
  const [daysTouched, setDaysTouched] = useState(false);
  const [pathLen, setPathLen] = useState<string>("");
  const [keySource, setKeySource] = useState<"generate" | "paste">("generate");
  const [keyType, setKeyType] = useState<KeyType>("EC-P384");
  const [keyName, setKeyName] = useState("");
  const [pem, setPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<IssueResultData | null>(null);
  const [createdId, setCreatedId] = useState<string | null>(null);

  const maxDays = settings?.maxCaDays ?? 7300;
  const keyTypes = settings?.keyTypes?.length ? settings.keyTypes : DEFAULT_KEY_TYPES;

  useEffect(() => {
    api.listCAs().then(setCas, (e) => setError(errorMessage(e)));
  }, []);

  useEffect(() => {
    if (!daysTouched) setDays(parentId ? 1825 : 3650);
  }, [parentId, daysTouched]);

  const parent = cas.find((c) => c.id === parentId);
  const allowedKeyTypes = keyTypesFor(parent?.keyType, keyTypes);
  const effKeyType = allowedKeyTypes.includes(keyType) ? keyType : allowedKeyTypes[0];
  const parentCandidates = cas.filter(
    (c) => c.pathLen !== 0 && !c.weakKey && new Date(c.notAfter).getTime() > Date.now(),
  );
  const parentMaxDays = parent ? Math.max(0, daysUntil(parent.notAfter)) : undefined;
  const effectiveMax = parentMaxDays !== undefined ? Math.min(maxDays, parentMaxDays) : maxDays;
  const daysInvalid = !Number.isInteger(days) || days < 1 || days > effectiveMax;
  const pathLenInvalid = pathLen !== "" && (!/^\d+$/.test(pathLen) || Number(pathLen) > 10);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    const key: KeySpec =
      keySource === "generate"
        ? { source: "generate", keyType: effKeyType, ...(keyName.trim() ? { name: keyName.trim() } : {}) }
        : {
            source: "paste",
            pem,
            ...(passphrase ? { passphrase } : {}),
            ...(keyName.trim() ? { name: keyName.trim() } : {}),
          };
    try {
      const r = await api.createCA({
        parentId: parentId || null,
        subject: cleanSubject(subject),
        days,
        pathLen: pathLen === "" ? null : Number(pathLen),
        key,
      });
      setCreatedId(r.ca.id);
      setResult({
        title: `CA "${r.ca.name}" created`,
        name: r.ca.name,
        certificatePem: r.certificatePem,
        chainPem: r.chainPem,
        privateKeyPem: r.privateKeyPem,
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title={parentId ? "Create intermediate CA" : "Create root CA"}
        subtitle="Only administrators can create certificate authorities"
      />
      <form onSubmit={submit}>
        <Paper sx={{ p: { xs: 2, sm: 3 } }}>
          <ErrorAlert error={error} />

          <Section title="Hierarchy">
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
                  <em>None – self-signed root CA</em>
                </MenuItem>
                {parentCandidates.map((c) => (
                  <MenuItem key={c.id} value={c.id}>
                    {c.name} ({c.isRoot ? "root" : "intermediate"}
                    {isPostQuantum(c.keyType) ? ", post-quantum" : ""}, expires {fmtDate(c.notAfter)})
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          </Section>

          <Section title="Subject">
            <SubjectFields value={subject} onChange={setSubject} cnHelp="e.g. Example Corp Root CA" />
          </Section>

          <Section title="Validity and constraints">
            <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" } }}>
              <TextField
                label="Validity (days)"
                type="number"
                required
                value={Number.isNaN(days) ? "" : days}
                onChange={(e) => {
                  setDaysTouched(true);
                  setDays(parseInt(e.target.value, 10));
                }}
                error={daysInvalid}
                helperText={
                  parent
                    ? `1–${effectiveMax} (cannot exceed parent expiry ${fmtDate(parent.notAfter)})`
                    : `1–${maxDays} days (≈ ${(days / 365).toFixed(1)} years)`
                }
                slotProps={{ htmlInput: { min: 1, max: effectiveMax } }}
              />
              <TextField
                label="Path length constraint"
                value={pathLen}
                onChange={(e) => setPathLen(e.target.value.trim())}
                error={pathLenInvalid}
                helperText="Empty = unlimited. 0 = this CA may only issue end-entity certificates."
              />
            </Box>
          </Section>

          <Section title="Private key">
            <RadioGroup row value={keySource} onChange={(e) => setKeySource(e.target.value as "generate" | "paste")}>
              <FormControlLabel value="generate" control={<Radio />} label="Generate new key" />
              <FormControlLabel value="paste" control={<Radio />} label="Paste my own key" />
            </RadioGroup>
            <Stack spacing={2} sx={{ mt: 1 }}>
              {keySource === "generate" ? (
                <>
                  <KeyTypeSelect value={effKeyType} onChange={setKeyType} options={allowedKeyTypes} />
                  <Alert severity="info">
                    The generated CA private key is shown <b>once</b> after creation. Download it then if you need an
                    offline copy.
                  </Alert>
                </>
              ) : (
                <>
                  <PemField label="Private key (PEM)" value={pem} onChange={setPem} required keyCheck issuerKeyType={parent?.keyType} />
                  <TextField
                    label="Key passphrase (if encrypted)"
                    type="password"
                    autoComplete="off"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </>
              )}
              <TextField
                label="Key name (optional)"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                helperText="Label shown in the key list. Defaults to the CA name."
              />
            </Stack>
          </Section>

          <Stack direction="row" spacing={1} sx={{ justifyContent: "flex-end" }}>
            <Button onClick={() => navigate(-1)}>Cancel</Button>
            <Button
              type="submit"
              variant="contained"
              disabled={
                busy ||
                !subject.commonName.trim() ||
                daysInvalid ||
                pathLenInvalid ||
                (keySource === "paste" && !pem.trim())
              }
            >
              {busy ? "Creating…" : "Create CA"}
            </Button>
          </Stack>
        </Paper>
      </form>

      <IssueResultDialog
        result={result}
        onClose={() => {
          setResult(null);
          if (createdId) navigate(`/cas/${createdId}`);
        }}
      />
    </>
  );
}
