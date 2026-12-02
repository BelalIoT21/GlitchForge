import { useState, useCallback, type FormEvent } from 'react'
import OwnershipVerifyModal from './OwnershipVerifyModal'

interface ScanInputProps {
  onSubmit: (url: string, scanTypes: string[], cookies?: Record<string, string>, crawl?: boolean) => void
  loading: boolean
}

const ALL_TYPES = ['sql', 'xss', 'csrf']

export default function ScanInput({ onSubmit, loading }: ScanInputProps) {
  const [url, setUrl] = useState('')
  const [scanTypes, setScanTypes] = useState<string[]>(ALL_TYPES)
  const [crawl, setCrawl] = useState(false)
  const [pendingVerifyUrl, setPendingVerifyUrl] = useState<string | null>(null)

  const toggleType = (type: string) => {
    setScanTypes(prev =>
      prev.includes(type) ? prev.filter(t => t !== type) : [...prev, type]
    )
  }

  const doSubmit = useCallback((targetUrl: string, cookies?: Record<string, string>) => {
    onSubmit(targetUrl, scanTypes, cookies, crawl)
  }, [scanTypes, crawl, onSubmit])

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    const targetUrl = url.trim()
    if (!targetUrl || scanTypes.length === 0) return
    // Ownership status (and any session cookie / security level needed to
    // scan behind a login) is resolved inside the modal itself.
    setPendingVerifyUrl(targetUrl)
  }

  const handleMouseMove = useCallback((e: React.MouseEvent<HTMLFormElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    const x = ((e.clientX - rect.left) / rect.width) * 100
    const y = ((e.clientY - rect.top) / rect.height) * 100
    e.currentTarget.style.setProperty('--mx', `${x}%`)
    e.currentTarget.style.setProperty('--my', `${y}%`)
  }, [])

  return (
    <>
    <form className="gf-scan" onSubmit={handleSubmit} onMouseMove={handleMouseMove}>
      <div className="gf-scan-row">
        <input
          type="text"
          className="gf-scan-input"
          placeholder="Enter target URL (e.g. http://testaspnet.vulnweb.com)"
          value={url}
          onChange={e => setUrl(e.target.value)}
          disabled={loading}
          autoFocus
        />
        <button
          type="submit"
          className="gf-scan-submit"
          disabled={loading || !url.trim() || scanTypes.length === 0}
        >
          {loading ? 'Scanning...' : crawl ? 'Scan Site' : 'Scan URL'}
          {!loading && (
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <line x1="5" y1="12" x2="19" y2="12"/>
              <polyline points="12 5 19 12 12 19"/>
            </svg>
          )}
        </button>
      </div>

      <div className="gf-scan-options">
        <div className="gf-scan-group">
          <span className="gf-scan-label">Scan Types</span>
          {ALL_TYPES.map(type => (
            <button
              key={type}
              type="button"
              className={`gf-chip ${scanTypes.includes(type) ? 'active' : ''}`}
              onClick={() => toggleType(type)}
              disabled={loading}
            >
              {type}
            </button>
          ))}
        </div>

        <div className="gf-scan-group">
          <span className="gf-scan-label">Mode</span>
          <div className="gf-mode-toggle">
            <button
              type="button"
              className={`gf-mode-option ${!crawl ? 'active' : ''}`}
              onClick={() => setCrawl(false)}
              disabled={loading}
            >
              Single URL
            </button>
            <button
              type="button"
              className={`gf-mode-option ${crawl ? 'active' : ''}`}
              onClick={() => setCrawl(true)}
              disabled={loading}
            >
              Crawl Site
            </button>
          </div>
        </div>
      </div>

      <div className="gf-scan-disclaimer">
        <span className="gf-scan-disclaimer-icon">&#9888;</span>
        <span>
          Pentest validation performs <strong>real exploitation</strong> to prove findings
          (e.g. it may submit forms or change data), not just passive detection.
          Only scan applications you own or have explicit permission to test.
        </span>
      </div>
    </form>

    {pendingVerifyUrl && (
      <OwnershipVerifyModal
        url={pendingVerifyUrl}
        onVerified={(cookies) => {
          const target = pendingVerifyUrl
          setPendingVerifyUrl(null)
          doSubmit(target, cookies)
        }}
        onCancel={() => setPendingVerifyUrl(null)}
      />
    )}
    </>
  )
}
