import { useEffect, useState } from 'react';
import { api, setAuthToken } from './api';
import { AdminDashboardView } from './components/AdminDashboardView';
import { AuthModal } from './components/AuthModal';
import { DashboardView } from './components/DashboardView';
import { DomainVerifyModal } from './components/DomainVerifyModal';
import { Footer } from './components/Footer';
import { LandingPage } from './components/LandingPage';
import { LiveScanView } from './components/LiveScanView';
import { Navbar, type AppView } from './components/Navbar';
import { ScanHistoryView } from './components/ScanHistoryView';
import type { DomainItem, User } from './types';

export default function App() {
  const [view, setView] = useState<AppView>('landing');
  const [user, setUser] = useState<User | null>(null);
  const [adminSetupRequired, setAdminSetupRequired] = useState(false);

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register' | 'bootstrap-admin'>('login');

  const [urlInput, setUrlInput] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [verifyDomain, setVerifyDomain] = useState<DomainItem | null>(null);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);

  useEffect(() => {
    api.auth
      .status()
      .then((res) => setAdminSetupRequired(res.adminSetupRequired))
      .catch(() => undefined);
  }, []);

  const loadDomains = async () => {
    try {
      const res = await api.domains.list();
      setDomains(res.domains);
    } catch {
      // Ignore if unauthenticated
    }
  };

  const handleAuthenticated = async (authedUser: User) => {
    setUser(authedUser);
    setAdminSetupRequired(false);
    await loadDomains();
    setView('dashboard');
  };

  const handleLogout = async () => {
    try {
      await api.auth.logout();
    } catch {
      // ignore
    }
    setAuthToken(null);
    setUser(null);
    setDomains([]);
    setActiveScanId(null);
    setView('landing');
  };

  const handleVerifyDomainRequest = async (rawUrl?: string) => {
    setActionError(null);
    const target = (rawUrl ?? urlInput).trim();
    if (!target) {
      setActionError('Enter a website URL (e.g., https://yourdomain.com).');
      return;
    }
    if (!user) {
      setUrlInput(target);
      setAuthMode('register');
      setAuthModalOpen(true);
      return;
    }
    setBusy(true);
    try {
      const res = await api.domains.createChallenge(target);
      setDomains((prev) => {
        const exists = prev.some((d) => d.id === res.domain.id);
        return exists ? prev.map((d) => (d.id === res.domain.id ? res.domain : d)) : [res.domain, ...prev];
      });
      setVerifyDomain(res.domain);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to start verification.');
    } finally {
      setBusy(false);
    }
  };

  const handleScanUrlRequest = async (rawUrl: string) => {
    setActionError(null);
    const target = rawUrl.trim();
    if (!target) {
      setActionError('Enter a website URL before launching a scan.');
      return;
    }
    if (!user) {
      setUrlInput(target);
      setAuthMode('register');
      setAuthModalOpen(true);
      return;
    }
    setBusy(true);
    try {
      const res = await api.scans.start({ url: target });
      setActiveScanId(res.scan.id);
      setView('live-scan');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to start scan.';
      setActionError(msg);
      // If ownership verification is missing, open the verification challenge flow directly
      if (msg.toLowerCase().includes('verified')) {
        try {
          const ch = await api.domains.createChallenge(target);
          setDomains((prev) =>
            prev.some((d) => d.id === ch.domain.id)
              ? prev.map((d) => (d.id === ch.domain.id ? ch.domain : d))
              : [ch.domain, ...prev]
          );
          setVerifyDomain(ch.domain);
        } catch {
          // Keep original validation error visible
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStartVerifiedDomainScan = async (domain: DomainItem) => {
    setVerifyDomain(null);
    setActionError(null);
    try {
      const res = await api.scans.start({ domainId: domain.id });
      setActiveScanId(res.scan.id);
      setView('live-scan');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to launch scan.');
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-[#05070B] text-slate-100">
      <Navbar
        currentView={view}
        user={user}
        onNavigate={(next) => {
          setActionError(null);
          setView(next);
        }}
        onOpenAuth={(mode) => {
          setAuthMode(mode);
          setAuthModalOpen(true);
        }}
        onLogout={handleLogout}
      />

      <main className="flex-1">
        {view === 'landing' && (
          <LandingPage
            urlInput={urlInput}
            onUrlChange={setUrlInput}
            onVerifyDomain={handleVerifyDomainRequest}
            onScanWebsite={handleScanUrlRequest}
            busy={busy}
            actionError={actionError}
          />
        )}

        {view === 'dashboard' && user && (
          <DashboardView
            domains={domains}
            onAddDomainClick={(u) => {
              if (u) handleVerifyDomainRequest(u);
              else setView('landing');
            }}
            onVerifyDomainClick={(dom) => setVerifyDomain(dom)}
            onStartScan={handleStartVerifiedDomainScan}
            onDomainDeleted={(id) => setDomains((prev) => prev.filter((d) => d.id !== id))}
            onOpenScan={(id) => {
              setActiveScanId(id);
              setView('live-scan');
            }}
          />
        )}

        {view === 'live-scan' && user && (
          <LiveScanView
            scanId={activeScanId}
            onRetryScan={handleScanUrlRequest}
            onBackToDashboard={() => setView('dashboard')}
          />
        )}

        {view === 'history' && user && (
          <ScanHistoryView
            onOpenScan={(id) => {
              setActiveScanId(id);
              setView('live-scan');
            }}
          />
        )}

        {view === 'admin' && user?.role === 'ADMIN' && <AdminDashboardView />}
      </main>

      <Footer onNavigateLanding={() => setView('landing')} />

      <AuthModal
        open={authModalOpen}
        initialMode={authMode}
        adminSetupRequired={adminSetupRequired}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={handleAuthenticated}
      />

      <DomainVerifyModal
        open={Boolean(verifyDomain)}
        domain={verifyDomain}
        onClose={() => setVerifyDomain(null)}
        onDomainUpdated={(updated) => {
          setVerifyDomain(updated);
          setDomains((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
        }}
        onStartScan={handleStartVerifiedDomainScan}
      />
    </div>
  );
}
