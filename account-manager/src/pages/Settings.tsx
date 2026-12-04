/// <reference types="vite/client" />
import AccountAuthorityNotice from '@/components/AccountAuthorityNotice'
import PageHeader from '@/components/PageHeader'
import NotImplemented from '@/components/NotImplemented'
import thirdPartyNotice from '../../NOTICE?raw'

export default function Settings() {
  return (
    <>
      <PageHeader
        title="Settings"
        description="Credential storage backend, backup retention, relay binding, and diagnostics."
      />
      <AccountAuthorityNotice />
      <NotImplemented requirement="FR-3">
        Storage backend selection appears once the keychain and encrypted-file
        stores are implemented.
      </NotImplemented>
      <section
        aria-labelledby="third-party-notices-heading"
        className="panel mt-6 p-4"
      >
        <h2
          id="third-party-notices-heading"
          className="text-base font-semibold"
        >
          Third-party notices
        </h2>
        <pre className="mt-3 whitespace-pre-wrap break-words font-mono text-xs text-ink-muted">
          {thirdPartyNotice}
        </pre>
      </section>
    </>
  )
}
