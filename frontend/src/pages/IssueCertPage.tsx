import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  FormControl,
  FormControlLabel,
  FormHelperText,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Radio,
  RadioGroup,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import CloseIcon from "@mui/icons-material/Close";
import {
  api,
  errorMessage,
  SELF_SIGNED,
  type CA,
  type KeyRecord,
  type KeySpec,
  type KeyType,
  type Profile,
  type Subject,
} from "../api";
import { useAuth } from "../auth";
import {
  DEFAULT_KEY_TYPES,
  ErrorAlert,
  KeyTypeSelect,
  PageHeader,
  Section,
  cleanSubject,
  keyTypeLabel,
} from "../components/common";
import { familyError, isPostQuantum, isWeakKeyType, keyTypesFor, weakKeyMessage } from "../keycheck";
import PemField from "../components/PemField";
import IssueResultDialog, { type IssueResultData } from "../components/IssueResultDialog";
import { PROFILE_LABELS, daysUntil, fmtDate, validateSan } from "../util";

type KeySource = "generate" | "existing" | "paste" | "csr";

export default function IssueCertPage() {
  const { settings } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [cas, setCas] = useState<CA[]>([]);
  const [keys, setKeys] = useState<KeyRecord[]>([]);
  const [caId, setCaId] = useState(params.get("caId") ?? "");
  const [subject, setSubject] = useState<Subject>({ commonName: "" });
  const [showSubjectExtras, setShowSubjectExtras] = useState(false);
  const [sans, setSans] = useState<string[]>([""]);
  const [includeCn, setIncludeCn] = useState(true);
  const [profile, setProfile] = useState<Profile>("server");
  const [days, setDays] = useState(397);
  const [keySource, setKeySource] = useState<KeySource>("generate");
  const [keyType, setKeyType] = useState<KeyType>("EC-P384");
  const [keyId, setKeyId] = useState("");
  const [pem, setPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [csr, setCsr] = useState("");
  const [csrInfo, setCsrInfo] = useState<string | null>(null);
  const [p12, setP12] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<IssueResultData | null>(null);
  const [created, setCreated] = useState<{ caId: string; serial: string } | null>(null);

  const keyTypes = settings?.keyTypes?.length ? settings.keyTypes : DEFAULT_KEY_TYPES;
  const maxCertDays = settings?.maxCertDays ?? 3650;

  useEffect(() => {
    Promise.all([api.listCAs(), api.listKeys()]).then(
      ([c, k]) => {
        setCas(c);
        setKeys(k);
        // Without any usable CA, self-signed is the only option: preselect it.
        if (!params.get("caId") && !c.some((x) => new Date(x.notAfter).getTime() > Date.now())) setCaId(SELF_SIGNED);
      },
      (e) => setError(errorMessage(e)),
    );
  }, []);

  const isSelf = caId === SELF_SIGNED;
  useEffect(() => {
    if (isSelf && keySource === "csr") setKeySource("generate");
  }, [isSelf, keySource]);

  const usableCas = useMemo(
    () => cas.filter((c) => !c.weakKey && new Date(c.notAfter).getTime() > Date.now()).sort((a, b) => a.name.localeCompare(b.name)),
    [cas],
  );
  const ca = cas.find((c) => c.id === caId);
  const caMaxDays = ca ? Math.max(0, daysUntil(ca.notAfter)) : maxCertDays;
  const effectiveMax = Math.min(maxCertDays, caMaxDays);
  const issuerKeyType = isSelf ? undefined : ca?.keyType;
  const allowedKeyTypes = keyTypesFor(issuerKeyType, keyTypes);
  const effKeyType = allowedKeyTypes.includes(keyType) ? keyType : allowedKeyTypes[0];
  const selectableKeys = keys.filter((k) => !k.usedByCA && !k.weakKey && !familyError(issuerKeyType, k.keyType));

  const sanErrors = sans.map((s) => (s.trim() ? validateSan(s) : null));
  const cleanSans = sans.map((s) => s.trim()).filter(Boolean);
  const dupSans = cleanSans.filter((s, i) => cleanSans.indexOf(s) !== i);
  const daysInvalid = !Number.isInteger(days) || days < 1 || days > effectiveMax;

  const canSubmit =
    !!caId &&
    !!subject.commonName.trim() &&
    !daysInvalid &&
    sanErrors.every((e) => !e) &&
    (keySource !== "existing" || !!keyId) &&
    (keySource !== "paste" || !!pem.trim()) &&
    (keySource !== "csr" || !!csr.trim());

  const setSan = (i: number, v: string) => {
    // Pasting a comma/space/newline separated list splits it into multiple rows.
    const parts = v.split(/[\s,;]+/).filter(Boolean);
    if (parts.length > 1) {
      const next = [...sans];
      next.splice(i, 1, ...parts);
      setSans(next);
    } else {
      setSans(sans.map((s, j) => (j === i ? v : s)));
    }
  };

  const readCsr = async () => {
    setError(null);
    setCsrInfo(null);
    try {
      const r = await api.parseCsr(csr);
      setSubject((s) => ({ ...s, ...r.subject, commonName: r.subject.commonName || s.commonName }));
      if (r.subject.organization || r.subject.organizationalUnit || r.subject.country) setShowSubjectExtras(true);
      const values = r.sans.map((s) => s.value).filter((v) => v !== r.subject.commonName);
      if (values.length) setSans(values);
      if (isWeakKeyType(r.keyType)) {
        setError(weakKeyMessage(r.keyType));
        return;
      }
      const mix = familyError(issuerKeyType, r.keyType);
      if (mix) {
        setError(mix);
        return;
      }
      setCsrInfo(
        `CSR OK – ${keyTypeLabel(r.keyType)} key, CN "${r.subject.commonName || "(none)"}", ${r.sans.length} SAN(s). Fields below were filled from the CSR; you can adjust them.`,
      );
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setError(null);
    let key: KeySpec;
    switch (keySource) {
      case "generate":
        key = { source: "generate", keyType: effKeyType };
        break;
      case "existing":
        key = { source: "existing", keyId };
        break;
      case "paste":
        key = { source: "paste", pem, ...(passphrase ? { passphrase } : {}) };
        break;
      case "csr":
        key = { source: "csr", csr };
        break;
    }
    try {
      const r = await api.issueCert(caId, {
        subject: cleanSubject(subject),
        sans: cleanSans,
        includeCnInSans: includeCn,
        profile,
        days,
        key,
        ...(keySource === "generate" && p12 ? { pkcs12Password: p12 } : {}),
      });
      setCreated({ caId: r.cert.caId, serial: r.cert.serial });
      setResult({
        title: `Certificate for ${r.cert.commonName} issued`,
        name: r.cert.commonName,
        certificatePem: r.certificatePem,
        chainPem: r.chainPem,
        privateKeyPem: r.privateKeyPem,
        pkcs12Base64: r.pkcs12Base64,
      });
    } catch (err) {
      setError(errorMessage(err));
      window.scrollTo({ top: 0, behavior: "smooth" });
    } finally {
      setBusy(false);
    }
  };

  const setSubj = (k: keyof Subject) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setSubject({ ...subject, [k]: e.target.value });

  return (
    <>
      <PageHeader
        title="Issue certificate"
        subtitle="Create a TLS certificate signed by one of the managed CAs, or a self-signed one for testing"
      />
      <form onSubmit={submit}>
        <Paper sx={{ p: { xs: 2, sm: 3 } }}>
          <ErrorAlert error={error} />

          <Section title="Issuer">
            <FormControl size="small" fullWidth required>
              <InputLabel>Certificate authority</InputLabel>
              <Select label="Certificate authority" value={caId} onChange={(e) => setCaId(e.target.value)}>
                <MenuItem value={SELF_SIGNED}>Self-signed (no CA – for testing)</MenuItem>
                {usableCas.map((c) => (
                  <MenuItem key={c.id} value={c.id}>
                    {c.name} {c.isRoot ? "(root)" : "(intermediate)"}
                    {isPostQuantum(c.keyType) ? " – post-quantum" : ""} – expires {fmtDate(c.notAfter)}
                  </MenuItem>
                ))}
              </Select>
              {ca?.isRoot && (
                <FormHelperText>
                  Tip: issuing end-entity certificates from an intermediate CA is recommended over issuing directly
                  from a root.
                </FormHelperText>
              )}
            </FormControl>
            {isSelf && (
              <Alert severity="info" sx={{ mt: 2 }}>
                A self-signed certificate is signed by its own key. No client trusts it automatically (browsers will
                warn), it has no chain and it cannot be revoked. Use it for quick tests only.
              </Alert>
            )}
          </Section>

          <Section title="Private key">
            <RadioGroup
              value={keySource}
              onChange={(e) => setKeySource(e.target.value as KeySource)}
              sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" } }}
            >
              <FormControlLabel value="generate" control={<Radio />} label="Generate new key" />
              <FormControlLabel
                value="existing"
                control={<Radio />}
                label={`Use stored key (${selectableKeys.length})`}
                disabled={selectableKeys.length === 0}
              />
              <FormControlLabel value="paste" control={<Radio />} label="Paste private key" />
              <FormControlLabel
                value="csr"
                control={<Radio />}
                label="Sign a CSR (key stays with you)"
                disabled={isSelf}
              />
            </RadioGroup>
            <Stack spacing={2} sx={{ mt: 1 }}>
              {keySource === "generate" && (
                <>
                  <KeyTypeSelect value={effKeyType} onChange={setKeyType} options={allowedKeyTypes} />
                  <TextField
                    label="PKCS#12 password (optional)"
                    type="password"
                    autoComplete="new-password"
                    value={p12}
                    onChange={(e) => setP12(e.target.value)}
                    helperText={`If set, a password-protected .p12 bundle (key + certificate${isSelf ? "" : " + chain"}) is offered as well.`}
                  />
                </>
              )}
              {keySource === "existing" && (
                <FormControl size="small" fullWidth required>
                  <InputLabel>Stored key</InputLabel>
                  <Select label="Stored key" value={keyId} onChange={(e) => setKeyId(e.target.value)}>
                    {selectableKeys.map((k) => (
                      <MenuItem key={k.id} value={k.id}>
                        {k.name} – {keyTypeLabel(k.keyType)} ({k.source}, used {k.usage.length}×)
                      </MenuItem>
                    ))}
                  </Select>
                  <FormHelperText>Keys used by a CA are not offered.</FormHelperText>
                </FormControl>
              )}
              {keySource === "paste" && (
                <>
                  <PemField label="Private key (PEM)" value={pem} onChange={setPem} required keyCheck issuerKeyType={issuerKeyType} />
                  <TextField
                    label="Key passphrase (if encrypted)"
                    type="password"
                    autoComplete="off"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </>
              )}
              {keySource === "csr" && (
                <>
                  <PemField label="Certificate signing request (PEM)" value={csr} onChange={setCsr} required keyCheck issuerKeyType={issuerKeyType} />
                  <Box>
                    <Button variant="outlined" onClick={readCsr} disabled={!csr.trim()}>
                      Read CSR
                    </Button>
                  </Box>
                  {csrInfo && <Alert severity="success">{csrInfo}</Alert>}
                </>
              )}
            </Stack>
          </Section>

          <Section title="Subject">
            <Stack spacing={2}>
              <TextField
                label="Common Name (CN)"
                required
                value={subject.commonName}
                onChange={setSubj("commonName")}
                helperText="e.g. app.example.internal or *.example.internal"
                error={!!subject.commonName.trim() && includeCn && !!validateSan(subject.commonName)}
              />
              {!showSubjectExtras ? (
                <Box>
                  <Button size="small" onClick={() => setShowSubjectExtras(true)}>
                    + Organisation, country and other subject fields
                  </Button>
                </Box>
              ) : (
                <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" } }}>
                  <TextField label="Organisation (O)" value={subject.organization ?? ""} onChange={setSubj("organization")} />
                  <TextField
                    label="Organisational unit (OU)"
                    value={subject.organizationalUnit ?? ""}
                    onChange={setSubj("organizationalUnit")}
                  />
                  <TextField
                    label="Country (C)"
                    value={subject.country ?? ""}
                    onChange={(e) => setSubject({ ...subject, country: e.target.value.toUpperCase().slice(0, 2) })}
                  />
                  <TextField label="State / province (ST)" value={subject.state ?? ""} onChange={setSubj("state")} />
                  <TextField label="Locality (L)" value={subject.locality ?? ""} onChange={setSubj("locality")} />
                  <TextField label="E-mail" value={subject.email ?? ""} onChange={setSubj("email")} />
                </Box>
              )}
            </Stack>
          </Section>

          <Section title="Subject alternative names">
            <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
              DNS names (wildcards such as <code>*.example.internal</code> allowed) or IP addresses. Paste a comma- or
              space-separated list to add several at once.
            </Typography>
            <Stack spacing={1}>
              {sans.map((s, i) => (
                <Stack key={i} direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
                  <TextField
                    placeholder={i === 0 ? "www.example.internal" : "another.example.internal"}
                    value={s}
                    onChange={(e) => setSan(i, e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        setSans([...sans, ""]);
                      }
                    }}
                    error={!!sanErrors[i] || dupSans.includes(s.trim())}
                    helperText={sanErrors[i] ?? (dupSans.includes(s.trim()) ? "Duplicate" : undefined)}
                    aria-label={`SAN ${i + 1}`}
                  />
                  <IconButton
                    aria-label="remove SAN"
                    onClick={() => setSans(sans.length > 1 ? sans.filter((_, j) => j !== i) : [""])}
                  >
                    <CloseIcon fontSize="small" />
                  </IconButton>
                </Stack>
              ))}
              <Box>
                <Button size="small" startIcon={<AddIcon />} onClick={() => setSans([...sans, ""])}>
                  Add SAN
                </Button>
              </Box>
              <FormControlLabel
                control={<Checkbox checked={includeCn} onChange={(e) => setIncludeCn(e.target.checked)} />}
                label="Also include the Common Name as a SAN (required by browsers)"
              />
            </Stack>
          </Section>

          <Section title="Usage and validity">
            <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" } }}>
              <FormControl size="small" fullWidth>
                <InputLabel>Profile</InputLabel>
                <Select label="Profile" value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
                  {(["server", "client", "server+client"] as Profile[]).map((p) => (
                    <MenuItem key={p} value={p}>
                      {PROFILE_LABELS[p]}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
              <TextField
                label="Validity (days)"
                type="number"
                required
                value={Number.isNaN(days) ? "" : days}
                onChange={(e) => setDays(parseInt(e.target.value, 10))}
                error={daysInvalid}
                helperText={
                  ca && caMaxDays < maxCertDays
                    ? `1–${effectiveMax} (capped by CA expiry ${fmtDate(ca.notAfter)})`
                    : `1–${maxCertDays} days`
                }
                slotProps={{ htmlInput: { min: 1, max: effectiveMax } }}
              />
            </Box>
            {days > 825 && !daysInvalid && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                Apple platforms (macOS, iOS) reject TLS server certificates valid for more than 825 days, even from a
                private CA. Consider a shorter validity if Apple clients will connect.
              </Alert>
            )}
          </Section>

          <Stack direction="row" spacing={1} sx={{ justifyContent: "flex-end" }}>
            <Button onClick={() => navigate(-1)}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={busy || !canSubmit}>
              {busy ? "Issuing…" : "Issue certificate"}
            </Button>
          </Stack>
        </Paper>
      </form>

      <IssueResultDialog
        result={result}
        onClose={() => {
          setResult(null);
          if (created)
            navigate(`/cas/${encodeURIComponent(created.caId)}/certs/${encodeURIComponent(created.serial)}`);
        }}
      />
    </>
  );
}
