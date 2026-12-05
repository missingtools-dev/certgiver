import { useState } from "react";
import { Link as RouterLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
  Alert,
  AppBar,
  Box,
  Button,
  Chip,
  Container,
  Divider,
  IconButton,
  ListItemIcon,
  Menu,
  MenuItem,
  Toolbar,
  Typography,
  useMediaQuery,
  useTheme,
} from "@mui/material";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import AccountCircleIcon from "@mui/icons-material/AccountCircle";
import LogoutIcon from "@mui/icons-material/Logout";
import PasswordIcon from "@mui/icons-material/Password";
import MenuIcon from "@mui/icons-material/Menu";
import { useAuth } from "../auth";

export default function Layout() {
  const { user, isAdmin, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const theme = useTheme();
  const narrow = useMediaQuery(theme.breakpoints.down("sm"));
  const [userMenu, setUserMenu] = useState<HTMLElement | null>(null);
  const [navMenu, setNavMenu] = useState<HTMLElement | null>(null);

  const nav = [
    { to: "/cas", label: "CAs" },
    { to: "/certs", label: "Certificates" },
    { to: "/keys", label: "Keys" },
    ...(isAdmin ? [{ to: "/users", label: "Users" }] : []),
  ];
  const active = (to: string) => location.pathname.startsWith(to);

  const doLogout = async () => {
    setUserMenu(null);
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <Box sx={{ minHeight: "100vh", bgcolor: "background.default" }}>
      <AppBar
        position="sticky"
        color="default"
        sx={{ borderBottom: 1, borderColor: "divider", bgcolor: "background.paper" }}
      >
        <Toolbar sx={{ gap: 1 }}>
          {narrow && (
            <IconButton edge="start" onClick={(e) => setNavMenu(e.currentTarget)} aria-label="menu">
              <MenuIcon />
            </IconButton>
          )}
          <VerifiedUserIcon color="primary" />
          <Typography
            variant="h6"
            component={RouterLink}
            to="/cas"
            sx={{ color: "text.primary", textDecoration: "none", fontWeight: 700, mr: 2 }}
          >
            CertGiver
          </Typography>
          {!narrow &&
            nav.map((n) => (
              <Button
                key={n.to}
                component={RouterLink}
                to={n.to}
                color={active(n.to) ? "primary" : "inherit"}
                sx={{ fontWeight: active(n.to) ? 700 : 400 }}
              >
                {n.label}
              </Button>
            ))}
          <Box sx={{ flexGrow: 1 }} />
          <Button
            color="inherit"
            startIcon={<AccountCircleIcon />}
            onClick={(e) => setUserMenu(e.currentTarget)}
            sx={{ textTransform: "none" }}
          >
            {!narrow && user?.username}
          </Button>
        </Toolbar>
      </AppBar>

      <Menu anchorEl={navMenu} open={!!navMenu} onClose={() => setNavMenu(null)}>
        {nav.map((n) => (
          <MenuItem
            key={n.to}
            selected={active(n.to)}
            onClick={() => {
              setNavMenu(null);
              navigate(n.to);
            }}
          >
            {n.label}
          </MenuItem>
        ))}
      </Menu>

      <Menu anchorEl={userMenu} open={!!userMenu} onClose={() => setUserMenu(null)}>
        <Box sx={{ px: 2, py: 1 }}>
          <Typography style={{ fontWeight: 600 }}>{user?.username}</Typography>
          <Chip
            size="small"
            label={user?.role === "admin" ? "Admin" : "Cert manager"}
            color={user?.role === "admin" ? "primary" : "default"}
            sx={{ mt: 0.5 }}
          />
        </Box>
        <Divider />
        <MenuItem
          onClick={() => {
            setUserMenu(null);
            navigate("/change-password");
          }}
        >
          <ListItemIcon>
            <PasswordIcon fontSize="small" />
          </ListItemIcon>
          Change password
        </MenuItem>
        <MenuItem onClick={doLogout}>
          <ListItemIcon>
            <LogoutIcon fontSize="small" />
          </ListItemIcon>
          Log out
        </MenuItem>
      </Menu>

      {user?.isRecovery && (
        <Alert severity="warning" square>
          You are logged in with the temporary <b>recovery-admin</b> account. Reset the other admin
          accounts, then restart the container without <code>RECOVERY_ADMIN=true</code>.
        </Alert>
      )}

      <Container maxWidth="lg" sx={{ py: 3 }}>
        <Outlet />
      </Container>
    </Box>
  );
}
