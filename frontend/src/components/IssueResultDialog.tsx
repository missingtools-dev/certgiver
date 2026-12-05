import { useState } from "react";
import {
  Alert,
  AlertTitle,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Stack,
  Typography,
} from "@mui/material";
import KeyIcon from "@mui/icons-material/Key";
import DownloadIcon from "@mui/icons-material/Download";
import { downloadBase64, downloadText, fileStem } from "../util";

export interface IssueResultData {
  title: string;
  /** Used as filename stem, e.g. the CN. */
  name: string;
  certificatePem?: string;
  chainPem?: string;
  privateKeyPem?: string;
  pkcs12Base64?: string;
}

/**
 * Shown right after something was generated. If a private key was generated in this request,
 * this is the only time it can be downloaded.
 */
export default function IssueResultDialog({
  result,
  onClose,
}: {
  result: IssueResultData | null;
  onClose: () => void;
}) {
  const [keyDownloaded, setKeyDownloaded] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);

  if (!result) return null;
  const stem = fileStem(result.name);
  const hasKey = !!result.privateKeyPem;
  const fullchain =
    result.certificatePem && result.chainPem
      ? result.certificatePem.trimEnd() + "\n" + result.chainPem.trimStart()
      : undefined;

  const reset = () => {
    setKeyDownloaded(false);
    setConfirmClose(false);
  };
  const requestClose = () => {
    if (hasKey && !keyDownloaded) setConfirmClose(true);
    else {
      reset();
      onClose();
    }
  };

  return (
    <>
      <Dialog open onClose={requestClose} maxWidth="sm" fullWidth>
        <DialogTitle>{result.title}</DialogTitle>
        <DialogContent>
          {hasKey && (
            <Alert severity="warning" variant="filled" icon={<KeyIcon />} sx={{ mb: 2 }}>
              <AlertTitle>This private key will never be shown again. Download it now.</AlertTitle>
              After you close this dialog, the private key can no longer be downloaded.
            </Alert>
          )}
          <Stack spacing={1.5}>
            {hasKey && (
              <Button
                variant="contained"
                color={keyDownloaded ? "success" : "warning"}
                startIcon={<KeyIcon />}
                onClick={() => {
                  downloadText(`${stem}.key`, result.privateKeyPem!);
                  setKeyDownloaded(true);
                }}
              >
                {keyDownloaded ? "Private key downloaded (download again)" : "Download private key (.key)"}
              </Button>
            )}
            {result.pkcs12Base64 && (
              <Button
                variant="outlined"
                startIcon={<DownloadIcon />}
                onClick={() => {
                  downloadBase64(`${stem}.p12`, result.pkcs12Base64!);
                  setKeyDownloaded(true);
                }}
              >
                PKCS#12 bundle (.p12) – includes the private key
              </Button>
            )}
            <Box
              sx={{
                display: "grid",
                gap: 1,
                gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr 1fr" },
              }}
            >
              {result.certificatePem && (
                <Button
                  variant="outlined"
                  startIcon={<DownloadIcon />}
                  onClick={() => downloadText(`${stem}.crt`, result.certificatePem!)}
                >
                  Certificate
                </Button>
              )}
              {result.chainPem && (
                <Button
                  variant="outlined"
                  startIcon={<DownloadIcon />}
                  onClick={() => downloadText(`${stem}.chain.pem`, result.chainPem!)}
                >
                  Chain
                </Button>
              )}
              {fullchain && (
                <Button
                  variant="outlined"
                  startIcon={<DownloadIcon />}
                  onClick={() => downloadText(`${stem}.fullchain.pem`, fullchain)}
                >
                  Full chain
                </Button>
              )}
            </Box>
            {!hasKey && (
              <Typography variant="body2" color="text.secondary">
                No private key was generated in this step, so there is no key to download.
              </Typography>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={requestClose}>Close</Button>
        </DialogActions>
      </Dialog>

      <Dialog open={confirmClose} onClose={() => setConfirmClose(false)}>
        <DialogTitle>Close without downloading the key?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            You have not downloaded the private key. Once closed, it can never be downloaded again.
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button variant="contained" onClick={() => setConfirmClose(false)}>
            Go back
          </Button>
          <Button
            color="error"
            onClick={() => {
              reset();
              onClose();
            }}
          >
            Close anyway
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
