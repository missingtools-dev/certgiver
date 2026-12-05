import { useEffect, useState } from "react";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import {
  Alert,
  Box,
  Breadcrumbs,
  Button,
  Chip,
  CircularProgress,
  Link,
  Paper,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import DownloadIcon from "@mui/icons-material/Download";
import { api, errorMessage, type CA, type Cert } from "../api";
import { useAuth } from "../auth";
import {
  ConfirmDialog,
  ErrorAlert,
  ExpiryText,
  InfoGrid,
  Mono,
  PageHeader,
  Section,
  KeyTypeText,
  keyTypeLabel,
} from "../components/common";
import { ALLOWED_KEY_TYPES_TEXT } from "../keycheck";
import CertTable from "../components/CertTable";
import { fmtDate, fmtDateTime } from "../util";

/** Returns ids of the CA and all descendants. */
function descendants(all: CA[], id: string): CA[] {
  const out: CA[] = [];
  const walk = (pid: string) =>
    all.filter((c) => c.parentId === pid).forEach((c) => {
      out.push(c);
      walk(c.id);
    });
  walk(id);
  return out;
}

export default function CADetailPage() {
  const { id = "" } = useParams();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [ca, setCa] = useState<CA | null>(null);
  const [all, setAll] = useState<CA[]>([]);
  const [certs, setCerts] = useState<Cert[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setCa(null);
    setCerts(null);
    setError(null);
    Promise.all([api.getCA(id), api.listCAs(), api.listCerts(id)]).then(
      ([c, list, cs]) => {
        setCa(c);
        setAll(list);
        setCerts(cs);
      },
      (e) => setError(errorMessage(e)),
    );
  }, [id]);

  if (error) return <ErrorAlert error={error} />;
  if (!ca || !certs) return <CircularProgress />;

  const children = all.filter((c) => c.parentId === ca.id);
  const desc = descendants(all, ca.id);
  const descCertCount = desc.reduce((n, c) => n + c.certCount, 0);
  const parents: CA[] = [];
  for (let p = all.find((c) => c.id === ca.parentId); p; p = all.find((c) => c.id === p!.parentId)) {
    parents.unshift(p);
  }
  const expired = new Date(ca.notAfter).getTime() < Date.now();

  const doDelete = async () => {
    setDeleting(true);
    try {
      await api.deleteCA(ca.id);
      navigate(ca.parentId ? `/cas/${ca.parentId}` : "/cas", { replace: true });
    } catch (e) {
      setError(errorMessage(e));
      setDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  const dl = (file: string, label: string) => (
    <Button
      key={file}
      size="small"
      variant="outlined"
      startIcon={<DownloadIcon />}
      href={api.caDownloadUrl(ca.id, file)}
    >
      {label}
    </Button>
  );

  return (
    <>
      <Breadcrumbs sx={{ mb: 1 }}>
        <Link component={RouterLink} to="/cas" underline="hover" color="inherit">
          CAs
        </Link>
        {parents.map((p) => (
          <Link key={p.id} component={RouterLink} to={`/cas/${p.id}`} underline="hover" color="inherit">
            {p.name}
          </Link>
        ))}
        <Typography color="text.primary">{ca.name}</Typography>
      </Breadcrumbs>

      <PageHeader
        title={ca.name}
        subtitle={ca.subjectDn}
        actions={
          <>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              component={RouterLink}
              to={`/certs/new?caId=${encodeURIComponent(ca.id)}`}
              disabled={expired || ca.weakKey}
            >
              Issue certificate
            </Button>
            {isAdmin && (
              <>
                <Button
                  variant="outlined"
                  component={RouterLink}
                  to={`/cas/new?parent=${encodeURIComponent(ca.id)}`}
                  disabled={expired || ca.weakKey || ca.pathLen === 0}
                  title={ca.pathLen === 0 ? "Path length 0: this CA cannot sign sub-CAs" : undefined}
                >
                  Create intermediate
                </Button>
                <Button variant="outlined" color="error" startIcon={<DeleteIcon />} onClick={() => setDeleteOpen(true)}>
                  Delete CA
                </Button>
              </>
            )}
          </>
        }
      />

      {ca.weakKey && (
        <Alert severity="error" sx={{ mb: 2 }}>
          This CA uses a {keyTypeLabel(ca.keyType)} key, which is no longer considered secure. It can no longer
          issue certificates or sub-CAs; existing certificates can still be revoked and its CRL is still published.
          Replace it with a new CA using {ALLOWED_KEY_TYPES_TEXT}.
        </Alert>
      )}

      {expired && (
        <Alert severity="error" sx={{ mb: 2 }}>
          This CA has expired and can no longer issue certificates.
        </Alert>
      )}

      <Paper sx={{ p: 2, mb: 3 }}>
        <InfoGrid
          rows={[
            ["Type", <>
              <Chip size="small" label={ca.isRoot ? "Root CA" : "Intermediate CA"} sx={{ mr: 1 }} />
              <Chip size="small" variant="outlined" label={ca.origin === "imported" ? "Imported" : "Created here"} />
            </>],
            ["Issuer", ca.issuerDn],
            ["Key", <KeyTypeText keyType={ca.keyType} weak={ca.weakKey} />],
            ["Valid from", fmtDate(ca.notBefore)],
            ["Valid until", <ExpiryText notAfter={ca.notAfter} />],
            ["Path length", ca.pathLen === null ? "Unlimited" : String(ca.pathLen)],
            ["Serial", <Mono>{ca.serial}</Mono>],
            ["SHA-256 fingerprint", <Mono>{ca.fingerprint}</Mono>],
            ["Created", `${fmtDateTime(ca.createdAt)} by ${ca.createdBy}`],
            ...(ca.crlUrl ? ([["CRL URL", <Mono>{ca.crlUrl}</Mono>]] as [string, React.ReactNode][]) : []),
          ]}
        />
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1, mt: 2 }}>
          {dl("cert.pem", "Certificate (PEM)")}
          {dl("cert.der", "Certificate (DER)")}
          {!ca.isRoot && dl("chain.pem", "Full chain (CA + issuers)")}
          {dl("crl.pem", "CRL (PEM)")}
          {dl("crl.der", "CRL (DER)")}
        </Box>
      </Paper>

      {(children.length > 0 || isAdmin) && (
        <Section title={`Sub-CAs (${children.length})`}>
          {children.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              No intermediate CAs under this CA.
            </Typography>
          ) : (
            <Paper>
              {children.map((c, i) => (
                <Box
                  key={c.id}
                  sx={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: 2,
                    alignItems: "center",
                    px: 2,
                    py: 1.25,
                    borderTop: i ? 1 : 0,
                    borderColor: "divider",
                  }}
                >
                  <Link component={RouterLink} to={`/cas/${c.id}`} style={{ fontWeight: 600 }} sx={{ flexGrow: 1 }}>
                    {c.name}
                  </Link>
                  <ExpiryText notAfter={c.notAfter} />
                  <Typography variant="body2" color="text.secondary">
                    {c.certCount} certs
                  </Typography>
                </Box>
              ))}
            </Paper>
          )}
        </Section>
      )}

      <Section title={`Certificates (${certs.length})`}>
        <CertTable certs={certs} />
      </Section>

      <ConfirmDialog
        open={deleteOpen}
        title={`Delete CA "${ca.name}"?`}
        danger
        confirmLabel="Delete permanently"
        requireText={ca.name}
        busy={deleting}
        onClose={() => setDeleteOpen(false)}
        onConfirm={doDelete}
      >
        <Alert severity="error">
          This permanently deletes this CA <b>and everything issued beneath it</b>:
          <ul style={{ margin: "8px 0 0", paddingLeft: 20 }}>
            <li>{desc.length} sub-CA(s)</li>
            <li>{certs.length + descCertCount} certificate(s), including revoked ones</li>
          </ul>
          Private keys are kept, and become deletable if nothing else uses them. This cannot be undone.
        </Alert>
      </ConfirmDialog>
    </>
  );
}
