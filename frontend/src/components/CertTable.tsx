import { Link as RouterLink } from "react-router-dom";
import {
  Chip,
  Link,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import { SELF_SIGNED, type CA, type Cert } from "../api";
import { ExpiryText, StatusChip } from "./common";
import { PROFILE_LABELS } from "../util";

export default function CertTable({ certs, cas }: { certs: Cert[]; cas?: CA[] }) {
  if (certs.length === 0) {
    return (
      <Typography variant="body2" color="text.secondary">
        No certificates.
      </Typography>
    );
  }
  const caName = (id: string) => cas?.find((c) => c.id === id)?.name ?? id;
  const sorted = [...certs].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  return (
    <TableContainer component={Paper}>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Common name / SANs</TableCell>
            {cas && <TableCell>CA</TableCell>}
            <TableCell sx={{ display: { xs: "none", sm: "table-cell" } }}>Profile</TableCell>
            <TableCell>Status</TableCell>
            <TableCell>Expires</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {sorted.map((c) => {
            const extra = c.sans.map((s) => s.value).filter((v) => v !== c.commonName);
            return (
              <TableRow key={`${c.caId}/${c.serial}`} hover>
                <TableCell sx={{ maxWidth: 360 }}>
                  <Link
                    component={RouterLink}
                    to={`/cas/${encodeURIComponent(c.caId)}/certs/${encodeURIComponent(c.serial)}`}
                    style={{ fontWeight: 600 }}
                    underline="hover"
                    sx={{ wordBreak: "break-all" }}
                  >
                    {c.commonName}
                  </Link>
                  {extra.length > 0 && (
                    <Typography variant="caption" color="text.secondary" component="div" noWrap>
                      {extra.slice(0, 3).join(", ")}
                      {extra.length > 3 ? ` +${extra.length - 3} more` : ""}
                    </Typography>
                  )}
                </TableCell>
                {cas && (
                  <TableCell>
                    {c.caId === SELF_SIGNED ? (
                      <Chip size="small" color="warning" variant="outlined" label="Self-signed" />
                    ) : (
                      <Link component={RouterLink} to={`/cas/${encodeURIComponent(c.caId)}`} underline="hover">
                        {caName(c.caId)}
                      </Link>
                    )}
                  </TableCell>
                )}
                <TableCell sx={{ display: { xs: "none", sm: "table-cell" } }}>
                  {PROFILE_LABELS[c.profile] ?? c.profile}
                </TableCell>
                <TableCell>
                  <StatusChip status={c.status} notAfter={c.notAfter} />
                </TableCell>
                <TableCell sx={{ whiteSpace: "nowrap" }}>
                  <ExpiryText notAfter={c.notAfter} />
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </TableContainer>
  );
}
