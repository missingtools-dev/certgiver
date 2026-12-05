import { useEffect, useMemo, useState } from "react";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import {
  Box,
  Button,
  CircularProgress,
  FormControl,
  InputAdornment,
  InputLabel,
  MenuItem,
  Select,
  TextField,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import SearchIcon from "@mui/icons-material/Search";
import { SELF_SIGNED, api, errorMessage, type CA, type Cert } from "../api";
import { ErrorAlert, PageHeader } from "../components/common";
import CertTable from "../components/CertTable";

export default function CertListPage() {
  const [params, setParams] = useSearchParams();
  const [cas, setCas] = useState<CA[]>([]);
  const [certs, setCerts] = useState<Cert[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const caId = params.get("caId") ?? "";
  const status = params.get("status") ?? "";
  const [q, setQ] = useState(params.get("q") ?? "");

  useEffect(() => {
    Promise.all([api.listCAs(), api.listCerts()]).then(
      ([a, c]) => {
        setCas(a);
        setCerts(c);
      },
      (e) => setError(errorMessage(e)),
    );
  }, []);

  const setParam = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    if (v) p.set(k, v);
    else p.delete(k);
    setParams(p, { replace: true });
  };

  const filtered = useMemo(() => {
    if (!certs) return [];
    const needle = q.trim().toLowerCase();
    return certs.filter(
      (c) =>
        (!caId || c.caId === caId) &&
        (!status || c.status === status) &&
        (!needle ||
          c.commonName.toLowerCase().includes(needle) ||
          c.sans.some((s) => s.value.toLowerCase().includes(needle)) ||
          c.serial.toLowerCase().includes(needle)),
    );
  }, [certs, caId, status, q]);

  return (
    <>
      <PageHeader
        title="Certificates"
        subtitle={certs ? `${filtered.length} of ${certs.length} shown` : undefined}
        actions={
          <>
            <Button variant="outlined" component={RouterLink} to={`/certs/new?caId=${SELF_SIGNED}`}>
              Self-signed certificate
            </Button>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              component={RouterLink}
              to={caId ? `/certs/new?caId=${encodeURIComponent(caId)}` : "/certs/new"}
            >
              Issue certificate
            </Button>
          </>
        }
      />
      <ErrorAlert error={error} />
      <Box
        sx={{
          display: "grid",
          gap: 2,
          mb: 2,
          gridTemplateColumns: { xs: "1fr", sm: "2fr 1fr 1fr" },
        }}
      >
        <TextField
          placeholder="Search CN, SAN or serial"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setParam("q", e.target.value);
          }}
          slotProps={{
            input: {
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" />
                </InputAdornment>
              ),
            },
          }}
        />
        <FormControl size="small">
          <InputLabel>CA</InputLabel>
          <Select label="CA" value={caId} onChange={(e) => setParam("caId", e.target.value)}>
            <MenuItem value="">All CAs</MenuItem>
            <MenuItem value={SELF_SIGNED}>Self-signed</MenuItem>
            {cas.map((c) => (
              <MenuItem key={c.id} value={c.id}>
                {c.name}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small">
          <InputLabel>Status</InputLabel>
          <Select label="Status" value={status} onChange={(e) => setParam("status", e.target.value)}>
            <MenuItem value="">Any status</MenuItem>
            <MenuItem value="valid">Valid</MenuItem>
            <MenuItem value="revoked">Revoked</MenuItem>
            <MenuItem value="expired">Expired</MenuItem>
          </Select>
        </FormControl>
      </Box>
      {!certs && !error ? <CircularProgress /> : <CertTable certs={filtered} cas={cas} />}
    </>
  );
}
