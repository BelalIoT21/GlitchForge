import { useState, useEffect, useCallback, useRef } from 'react'
import { getOwnershipStatus, createOwnershipChallenge, verifyOwnershipChallenge } from '../../api/client'
import type { OwnershipChallenge } from '../../api/types'

interface OwnershipVerifyModalProps {
  url: string
  onVerified: (cookies?: Record<string, string>) => void
  onCancel: () => void
}

type Stage = 'loading' | 'proof' | 'verifying' | 'auth'

const SECURITY_LEVELS = ['low', 'medium', 'high', 'impossible']

export default function OwnershipVerifyModal({ url, onVerified, onCancel }: OwnershipVerifyModalProps) {
  const [stage, setStage] = useState<Stage>('loading')
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(null)
  const [hostname, setHostname] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState<string | null>(null)
  const [phpSessionId, setPhpSessionId] = useState('')
  const [securityLevel, setSecurityLevel] = useState('low')
  const [isSecurityOpen, setIsSecurityOpen] = useState(false)
  const securityRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (securityRef.current && !securityRef.current.contains(event.target as Node)) {
        setIsSecurityOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  const init = useCallback(async () => {
    setStage('loading')
    setError(null)
    try {
      const status = await getOwnershipStatus(url)
      setHostname(status.hostname)
      if (status.verified) {
        setStage('auth')
      } else {
        const data = await createOwnershipChallenge(url)
        setChallenge(data)
        setStage('proof')
      }
    } catch {
      setError('Could not reach the backend. Is it running?')
      setStage('proof')
    }
  }, [url])

  useEffect(() => {
    init()
  }, [init])

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text)
    setCopied(key)
    setTimeout(() => setCopied(null), 1500)
  }

  const handleVerify = async () => {
    setStage('verifying')
    setError(null)
    try {
      const result = await verifyOwnershipChallenge(url)
      if (result.verified) {
        setStage('auth')
      } else {
        setError(result.message || 'Verification token was not found.')
        setStage('proof')
      }
    } catch {
      setError('Verification request failed. Try again.')
      setStage('proof')
    }
  }

  const handleStartScan = () => {
    const cookies = phpSessionId.trim()
      ? { PHPSESSID: phpSessionId.trim(), security: securityLevel }
      : undefined
    onVerified(cookies)
  }

  return (
    <div className="gf-own-overlay">
      <div className="gf-own-modal">
        <div className="gf-own-header">
          <div className="gf-own-title">
            {stage === 'auth' ? 'Scan Setup' : 'Verify You Own This Target'}
          </div>
          <button className="gf-own-close" onClick={onCancel} aria-label="Cancel">&times;</button>
        </div>

        {stage === 'loading' && <div className="gf-own-loading">Checking verification status&hellip;</div>}

        {(stage === 'proof' || stage === 'verifying') && (
          <>
            <p className="gf-own-intro">
              GlitchForge performs real exploitation to prove vulnerabilities, so it only scans
              domains you've proven you control. Prove it for <strong>{challenge?.hostname || hostname || url}</strong>{' '}
              using any <em>one</em> of the methods below.
            </p>

            {challenge && (
              <div className="gf-own-methods">
                {challenge.methods.meta_tag && (
                  <div className="gf-own-method">
                    <div className="gf-own-method-title">1. Meta tag</div>
                    <div className="gf-own-method-desc">{challenge.methods.meta_tag.description}</div>
                    <div className="gf-own-snippet-row">
                      <code className="gf-own-snippet">{challenge.methods.meta_tag.snippet}</code>
                      <button
                        className="gf-ev-copy-btn"
                        onClick={() => handleCopy(challenge.methods.meta_tag!.snippet!, 'meta')}
                      >
                        {copied === 'meta' ? 'Copied!' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}

                {challenge.methods.well_known_file && (
                  <div className="gf-own-method">
                    <div className="gf-own-method-title">2. Well-known file</div>
                    <div className="gf-own-method-desc">
                      {challenge.methods.well_known_file.description} at{' '}
                      <code>{challenge.methods.well_known_file.url}</code>
                    </div>
                    <div className="gf-own-snippet-row">
                      <code className="gf-own-snippet">{challenge.methods.well_known_file.content}</code>
                      <button
                        className="gf-ev-copy-btn"
                        onClick={() => handleCopy(challenge.methods.well_known_file!.content!, 'file')}
                      >
                        {copied === 'file' ? 'Copied!' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}

                {challenge.methods.dns_txt && (
                  <div className="gf-own-method">
                    <div className="gf-own-method-title">3. DNS TXT record</div>
                    <div className="gf-own-method-desc">{challenge.methods.dns_txt.description}</div>
                    <div className="gf-own-snippet-row">
                      <code className="gf-own-snippet">
                        {challenge.methods.dns_txt.host} TXT "{challenge.methods.dns_txt.value}"
                      </code>
                      <button
                        className="gf-ev-copy-btn"
                        onClick={() => handleCopy(challenge.methods.dns_txt!.value!, 'dns')}
                      >
                        {copied === 'dns' ? 'Copied!' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {error && <div className="gf-own-error">{error}</div>}

            <div className="gf-own-actions">
              <button className="gf-own-btn gf-own-btn-secondary" onClick={onCancel}>
                Cancel
              </button>
              <button
                className="gf-own-btn gf-own-btn-primary"
                onClick={handleVerify}
                disabled={stage === 'verifying' || !challenge}
              >
                {stage === 'verifying' ? 'Checking...' : "I've added it — Verify Now"}
              </button>
            </div>
          </>
        )}

        {stage === 'auth' && (
          <>
            <p className="gf-own-intro">
              <strong>{hostname || url}</strong> is verified. If this app requires a session to
              reach the pages you want scanned (e.g. it's behind a login), add that below &mdash;
              otherwise just start the scan.
            </p>

            <div className="gf-scan-auth-row">
              <div className="gf-scan-auth-field">
                <label htmlFor="own-phpsessid">Session Cookie (e.g. PHPSESSID)</label>
                <input
                  id="own-phpsessid"
                  type="text"
                  className="gf-scan-auth-input"
                  placeholder="e.g. f309cc067520e7d8f6de2320f5726cf3"
                  value={phpSessionId}
                  onChange={e => setPhpSessionId(e.target.value)}
                />
              </div>

              {phpSessionId.trim() && (
                <div className="gf-scan-auth-field" ref={securityRef}>
                  <label>Security Level</label>
                  <div className="gf-custom-select-container">
                    <div
                      className={`gf-scan-auth-select ${isSecurityOpen ? 'active' : ''}`}
                      onClick={() => setIsSecurityOpen(!isSecurityOpen)}
                    >
                      {securityLevel}
                    </div>
                    {isSecurityOpen && (
                      <div className="gf-custom-dropdown-list">
                        {SECURITY_LEVELS.map(level => (
                          <div
                            key={level}
                            className={`gf-custom-dropdown-item ${securityLevel === level ? 'selected' : ''}`}
                            onClick={() => {
                              setSecurityLevel(level)
                              setIsSecurityOpen(false)
                            }}
                          >
                            {level}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="gf-own-actions">
              <button className="gf-own-btn gf-own-btn-secondary" onClick={onCancel}>
                Cancel
              </button>
              <button className="gf-own-btn gf-own-btn-primary" onClick={handleStartScan}>
                Start Scan
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
