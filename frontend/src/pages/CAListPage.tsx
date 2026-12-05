import { useEffect, useMemo, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  Link,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import UploadIcon from "@mui/icons-material/Upload";
import AccountTreeIcon from "@mui/icons-material/AccountTree";
import { SELF_SIGNED, api, errorMessage, type CA } from "../api";
import { useAuth } from "../auth";
import { ErrorAlert, ExpiryText, PageHeader, KeyTypeText } from "../components/common";

interface Node {
  ca: CA;
  children: Node[];
}

function buildTree(cas: CA[]): Node[] {
  const byId = new Map<string, Node>();
  cas.forEach((ca) => byId.set(ca.id, { ca, children: [] }));
  const roots: Node[] = [];
  byId.forEach((n) => {
    const p = n.ca.parentId ? byId.get(n.ca.parentId) : undefined;
    if (p) p.children.push(n);
    else roots.push(n);
  });
  const sort = (ns: Node[]) => {
    ns.sort((a, b) => a.ca.name.localeCompare(b.ca.name));
    ns.forEach((n) => sort(n.children));
  };
  sort(roots);
  return roots;
}

function CARow({ node, depth }: { node: Node; depth: number }) {
  const { ca } = node;
  return (
    <>
      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: { xs: "1fr", md: "minmax(0,1fr) 180px 170px 110px" },
          gap: { xs: 0.5, md: 2 },
          alignItems: "center",
          px: 2,
          py: 1.5,
          pl: { xs: 2 + depth * 2, md: 2 + depth * 4 },
          borderTop: 1,
          borderColor: "divider",
        }}
      >
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
            {depth > 0 && (
              <Typography color="text.disabled" component="span">
                └
              </Typography>
            )}
            <Link component={RouterLink} to={`/cas/${ca.id}`} style={{ fontWeight: 600 }} underline="hover">
              {ca.name}
            </Link>
            <Chip size="small" variant="outlined" label={ca.isRoot ? "Root" : "Intermediate"} />
            {ca.origin === "imported" && <Chip size="small" variant="outlined" label="Imported" />}
          </Stack>
          <Typography variant="caption" color="text.secondary" sx={{ wordBreak: "break-all" }}>
            {ca.subjectDn}
          </Typography>
        </Box>
        <Typography variant="body2" color="text.secondary">
          <KeyTypeText keyType={ca.keyType} weak={ca.weakKey} />
        </Typography>
        <Box>
          <ExpiryText notAfter={ca.notAfter} />
        </Box>
        <Typography variant="body2" color="text.secondary">
          {ca.certCount} cert{ca.certCount === 1 ? "" : "s"}
        </Typography>
      </Box>
      {node.children.map((c) => (
        <CARow key={c.ca.id} node={c} depth={depth + 1} />
      ))}
    </>
  );
}

export default function CAListPage() {
  const { isAdmin } = useAuth();
  const [cas, setCas] = useState<CA[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.listCAs().then(setCas, (e) => setError(errorMessage(e)));
  }, []);

  const tree = useMemo(() => (cas ? buildTree(cas) : []), [cas]);

  return (
    <>
      <PageHeader
        title="Certificate authorities"
        subtitle="Root and intermediate CAs available for issuing certificates"
        actions={
          <>
            <Button variant="outlined" component={RouterLink} to="/certs/new" disabled={!cas?.length}>
              Issue certificate
            </Button>
            <Button variant="outlined" component={RouterLink} to={`/certs/new?caId=${SELF_SIGNED}`}>
              Self-signed certificate
            </Button>
            {isAdmin && (
              <>
                <Button variant="outlined" startIcon={<UploadIcon />} component={RouterLink} to="/cas/import">
                  Import CA
                </Button>
                <Button variant="contained" startIcon={<AddIcon />} component={RouterLink} to="/cas/new">
                  New root CA
                </Button>
              </>
            )}
          </>
        }
      />
      <ErrorAlert error={error} />
      {!cas && !error && <CircularProgress />}
      {cas && cas.length === 0 && (
        <Paper sx={{ p: 6, textAlign: "center" }}>
          <AccountTreeIcon sx={{ fontSize: 48, color: "text.disabled" }} />
          <Typography variant="h6" sx={{ mt: 1 }}>
            No certificate authorities yet
          </Typography>
          <Typography color="text.secondary" sx={{ mb: 2 }}>
            {isAdmin
              ? "Create a new root CA or import an existing one to get started."
              : "An administrator needs to create a CA before CA-signed certificates can be issued."}{" "}
            For a quick test certificate you can create a self-signed one without any CA.
          </Typography>
          <Stack direction="row" spacing={1} sx={{ justifyContent: "center" }}>
            {isAdmin && (
              <Button variant="contained" component={RouterLink} to="/cas/new">
                Create root CA
              </Button>
            )}
            <Button variant="outlined" component={RouterLink} to={`/certs/new?caId=${SELF_SIGNED}`}>
              Self-signed certificate
            </Button>
          </Stack>
        </Paper>
      )}
      {cas && cas.length > 0 && (
        <Paper sx={{ overflow: "hidden" }}>
          <Box
            sx={{
              display: { xs: "none", md: "grid" },
              gridTemplateColumns: "minmax(0,1fr) 180px 170px 110px",
              gap: 2,
              px: 2,
              py: 1,
              bgcolor: "action.hover",
            }}
          >
            {["Name", "Key", "Expires", "Certificates"].map((h) => (
              <Typography key={h} variant="caption" style={{ fontWeight: 700 }} color="text.secondary">
                {h}
              </Typography>
            ))}
          </Box>
          {tree.map((n) => (
            <CARow key={n.ca.id} node={n} depth={0} />
          ))}
        </Paper>
      )}
    </>
  );
}
