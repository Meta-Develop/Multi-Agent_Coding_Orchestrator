import { useEffect, useState } from 'react'
import { accountAuthorityState, type AccountAuthorityState } from '@/lib/tauri'

export default function AccountAuthorityNotice({
  onRetry,
}: {
  onRetry?: () => void
}) {
  const [state, setState] = useState<AccountAuthorityState | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    accountAuthorityState()
      .then(
        (value) => {
          if (active) setState(value)
        },
        () => {
          if (active) setFailed(true)
        },
      )
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  async function retry() {
    setLoading(true)
    setFailed(false)
    try {
      setState(await accountAuthorityState())
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
      onRetry?.()
    }
  }

  return (
    <section
      className="panel mb-4 p-4"
      aria-labelledby="account-authority-heading"
    >
      <h2 id="account-authority-heading" className="text-base font-semibold">
        Account authority
      </h2>
      <p className="mt-2 text-sm" role="status">
        {loading
          ? 'Checking account authority…'
          : failed
            ? 'Account authority state could not be checked. Configure the genuine managed authority, then retry.'
            : state?.message}
      </p>
      {state && (
        <p className="mt-2 text-sm" role="status" aria-atomic="true">
          {`Last completed check ${state.checkGeneration}: ${
            {
              ready: 'Ready',
              'setup-required': 'Setup required',
              'invalid-configuration': 'Invalid configuration',
              unavailable: 'Unavailable',
            }[state.state]
          }.`}
        </p>
      )}
      {state?.state !== 'ready' && (
        <p className="mt-2 text-sm">
          Dashboard, Workbench, Settings and independent pages remain available.
          Ask the operator to configure or restore the genuine authority
          connection. Windows requires the installed private
          authority-connection.json. Account operations remain unavailable until
          it is reachable and validated.
        </p>
      )}
      <button
        type="button"
        className="btn mt-3"
        disabled={loading}
        onClick={() => void retry()}
      >
        {loading ? 'Checking account authority…' : 'Retry account authority'}
      </button>
    </section>
  )
}
