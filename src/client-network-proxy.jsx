import { useEffect, useId, useRef, useState } from 'react'
import { Hint, SettingsLabel } from './client-hint.jsx'
import { Button, Input, Switch } from './client-primitives.jsx'
import { CHANNEL, unwrap } from './rpc-contract.js'
import { fill, usePreferenceSnapshot } from './client-shared.js'
import {
  PROXY_FIELDS,
  PROXY_SETTINGS_DEFAULTS,
  PROXY_URL_SCHEMES,
  PROXY_URL_FIELD,
  validateProxyUrl,
} from './settings-contract.js'

const CATEGORY_FIELDS = ['proxyModelSse', 'proxyQuota', 'proxyAuth', 'proxyWebSocket', 'proxyImage']
const CATEGORY_HINT_KEYS = {
  proxyModelSse: 'proxyModelSseHint',
  proxyQuota: 'proxyQuotaHint',
  proxyAuth: 'proxyAuthHint',
  proxyWebSocket: 'proxyWebSocketHint',
  proxyImage: 'proxyImageHint',
}

/** Explain what looks wrong without acting as the authority: validateProxyUrl() decides. */
function proxyUrlProblem(raw) {
  const text = String(raw ?? '').trim()
  if (text === '') return 'proxyUrlRequired'
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text)
  if (!scheme || !PROXY_URL_SCHEMES.includes(scheme[1].toLowerCase())) return 'proxyUrlProtocol'
  const authority = text.slice(scheme[0].length).split(/[/?#]/, 1)[0] ?? ''
  if (authority.includes('@')) return 'proxyUrlCredentials'
  try {
    const url = new URL(text)
    if (url.username !== '' || url.password !== '') return 'proxyUrlCredentials'
  } catch { /* the generic invalid address message explains the rest */ }
  return 'proxyUrlInvalid'
}

/** Empty clears the address unless the caller requires one; everything else goes through the shared validator. */
function checkProxyUrl(raw, required) {
  const text = String(raw ?? '').trim()
  if (text === '') return required ? { error: 'proxyUrlRequired' } : { value: '' }
  try {
    return { value: validateProxyUrl(text) }
  } catch {
    return { error: proxyUrlProblem(text) }
  }
}

/** Independent proxy for selected Codex Subscription outbound requests. */
export function NetworkProxyCard({ rpc, preference, t }) {
  const snapshot = usePreferenceSnapshot(preference)
  const inputId = useId()
  const [draft, setDraft] = useState(null)
  const [urlError, setUrlError] = useState(undefined)
  const [test, setTest] = useState(undefined)
  const [testBusy, setTestBusy] = useState(false)
  const [saveBusy, setSaveBusy] = useState(false)
  const [feedback, setFeedback] = useState(undefined)
  const alive = useRef(false)
  const testSeq = useRef(0)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
      testSeq.current += 1
    }
  }, [])

  const ready = snapshot.status === 'ready' && snapshot.writable === true
  const saved = field => snapshot[field] ?? PROXY_SETTINGS_DEFAULTS[field]
  const current = field => draft && Object.hasOwn(draft, field) ? draft[field] : saved(field)

  if (snapshot.status !== 'ready') {
    const loading = snapshot.status === 'loading'
    return <section className="codexSubscriptionCard codexSubscriptionPreferencesCard" aria-label={t('proxyTitle')} aria-busy={loading || undefined}>
      <div className="codexSubscriptionPreference">
        <div className="codexSubscriptionPreferenceCopy">
          <SettingsLabel>{t('proxyTitle')}</SettingsLabel>
          <Hint>{t(loading ? 'proxyLoading' : 'proxyUnavailable')}</Hint>
        </div>
        {loading ? null : <Button type="button" variant="outline" size="sm" onClick={() => { void preference.retry?.() }}>{t('preferenceRetry')}</Button>}
      </div>
    </section>
  }

  const enabled = current('proxyEnabled') === true
  const url = String(current('proxyUrl') ?? '')
  const dirty = PROXY_FIELDS.some(field => {
    const next = current(field)
    const previous = saved(field)
    if (field !== PROXY_URL_FIELD) return next !== previous
    return String(next ?? '').trim() !== String(previous ?? '').trim()
  })

  const edit = (field, value) => {
    setDraft(previous => ({ ...(previous ?? {}), [field]: value }))
    setFeedback(undefined)
  }

  const editUrl = value => {
    testSeq.current += 1
    setTest(undefined)
    setTestBusy(false)
    setUrlError(undefined)
    edit('proxyUrl', value)
  }

  const buildPatch = checkedUrl => Object.fromEntries(PROXY_FIELDS.map(field => [
    field,
    field === PROXY_URL_FIELD
      ? checkedUrl
      : typeof current(field) === 'boolean' ? current(field) : PROXY_SETTINGS_DEFAULTS[field],
  ]))

  const save = async () => {
    if (saveBusy || !ready) return
    setFeedback(undefined)
    const checked = checkProxyUrl(url, enabled)
    if (checked.error) { setUrlError(checked.error); return }
    setUrlError(undefined)
    setSaveBusy(true)
    try {
      const accepted = await preference.set(buildPatch(checked.value))
      if (!alive.current) return
      if (accepted) {
        setDraft(null)
        setFeedback({ kind: 'saved' })
      } else {
        setFeedback({ kind: 'failed' })
      }
    } catch {
      if (alive.current) setFeedback({ kind: 'failed' })
    } finally {
      if (alive.current) setSaveBusy(false)
    }
  }

  const runTest = async () => {
    if (testBusy || saveBusy) return
    const checked = checkProxyUrl(url, true)
    if (checked.error) {
      testSeq.current += 1
      setTest(undefined)
      setUrlError(checked.error)
      return
    }
    setUrlError(undefined)
    setFeedback(undefined)
    const seq = ++testSeq.current
    setTestBusy(true)
    setTest({ status: 'testing' })
    try {
      const value = unwrap(await rpc.call(CHANNEL, 'proxy/test', { proxyUrl: checked.value }))
      if (!alive.current || seq !== testSeq.current) return
      if (value?.ok === true) {
        setTest({ status: 'ok', latencyMs: value.latencyMs })
      } else {
        setTest({ status: 'failed', error: typeof value?.error === 'string' && value.error.trim() !== '' ? value.error : '' })
      }
    } catch (error) {
      if (!alive.current || seq !== testSeq.current) return
      setTest({ status: 'failed', error: typeof error?.message === 'string' && error.message.trim() !== '' ? error.message : '' })
    } finally {
      if (alive.current && seq === testSeq.current) setTestBusy(false)
    }
  }

  const locked = !ready || saveBusy || testBusy
  return <section className="codexSubscriptionCard codexSubscriptionPreferencesCard codexSubscriptionProxyCard" aria-label={t('proxyTitle')} aria-busy={testBusy || saveBusy || undefined}>
    <div className="codexSubscriptionPreference">
      <div className="codexSubscriptionPreferenceCopy">
        <SettingsLabel description={t('proxyEnabledHint')}>{t('proxyTitle')}</SettingsLabel>
        <Hint>{t('proxyEnabledHint')}</Hint>
      </div>
      <Switch checked={enabled} label={t('proxyEnabled')} disabled={locked} onChange={next => edit('proxyEnabled', next)} />
    </div>
    <div className="codexSubscriptionDivider" />
    <div className="codexSubscriptionProxyUrl">
      <SettingsLabel as="label" htmlFor={inputId}>{t('proxyUrlLabel')}</SettingsLabel>
      <Input id={inputId} className="codexSubscriptionInput" type="url" inputMode="url" spellCheck={false} autoComplete="off"
        placeholder="http://127.0.0.1:10809" aria-label={t('proxyUrlLabel')} aria-invalid={urlError ? true : undefined}
        value={url} disabled={locked} onChange={event => editUrl(event.currentTarget.value)} />
      <Hint>{t('proxyUrlHint')}</Hint>
      {urlError ? <span role="alert" className="codexSubscriptionError">{t(urlError)}</span> : null}
    </div>
    <div className="codexSubscriptionDivider" />
    <div className="codexSubscriptionProxyOptions">
      <Hint>{t('proxyCategoriesHint')}</Hint>
      {CATEGORY_FIELDS.map(field => <div className="codexSubscriptionPreference" key={field}>
        <div className="codexSubscriptionPreferenceCopy">
          <SettingsLabel description={t(CATEGORY_HINT_KEYS[field])}>{t(field)}</SettingsLabel>
          <Hint>{t(CATEGORY_HINT_KEYS[field])}</Hint>
        </div>
        <Switch checked={current(field) === true} label={t(field)} disabled={locked} onChange={next => edit(field, next)} />
      </div>)}
      <Hint>{t('proxyNoFallbackHint')}</Hint>
    </div>
    <div className="codexSubscriptionProxyActions codexSubscriptionActions">
      <Button type="button" variant="outline" size="sm" disabled={locked} onClick={() => { void runTest() }}>{t(testBusy ? 'proxyTesting' : 'proxyTestAction')}</Button>
      <Button type="button" variant="outline" size="sm" disabled={locked || !dirty} onClick={() => { void save() }}>{t(saveBusy ? 'proxySaving' : 'proxySaveAction')}</Button>
    </div>
    <div className="codexSubscriptionProxyFeedback" aria-live="polite">
      {test?.status === 'ok' ? <span role="status">{fill(t('proxyTestOk'), { latency: String(test.latencyMs ?? '') })}</span> : null}
      {test?.status === 'failed' ? <span role="alert" className="codexSubscriptionError">{test.error ? fill(t('proxyTestFailedDetail'), { error: test.error }) : t('proxyTestFailed')}</span> : null}
      {feedback?.kind === 'saved' ? <span role="status" className="codexSubscriptionProxySaved">{t('proxySaved')}</span> : null}
      {feedback?.kind === 'failed' ? <span role="alert" className="codexSubscriptionError">{t('proxySaveFailed')}</span> : null}
      {test?.status === 'ok' ? <Hint>{t('proxyTestNote')}</Hint> : null}
    </div>
  </section>
}
