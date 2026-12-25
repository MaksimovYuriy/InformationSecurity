import { Summary } from './Summary'
import { useCallback, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Api, type Models, type Schema } from './api'
import { Session, useSession, type Run } from './common'
import { Scan } from './Scan'
import { Compare, History, Lookup, Report, Rules } from './Results'
import './style.css'

const tabs = {
  scan: 'Новый аудит',
  saved: 'Сводки',
  history: 'История',
  report: 'Отчёт',
  compare: 'Сравнение',
  rules: 'Правила',
}
type Page = keyof typeof tabs
function Workspace({ profiles }: { profiles: Models['Provider'][] }) {
  const { api, run } = useSession()
  const [page, setPage] = useState<Page>('scan')
  const [scan, setScan] = useState<Models['ScanResponse']>()
  const [report, setReport] = useState<Models['ReportResponse']>()
  const [history, setHistory] = useState<Models['HistoryPage']>()
  const [rules, setRules] = useState<string[]>([])
  const [pair, select] = useState({ before_id: '', after_id: '' })
  function show(next: Page) {
    setPage(next)
    window.scrollTo(0, 0)
  }
  function navigate(next: Page, offset = 0) {
    run(async () => {
      if (next === 'history') setHistory(await api.history(offset))
      if (next === 'rules') setRules(await api.rules())
      show(next)
    })
  }
  function open(id: string) {
    run(async () => {
      const result = await api.report(id)
      setReport(result)
      show('report')
    })
  }
  function done(result: Models['ScanResponse']) {
    setScan(result)
    show('saved')
  }
  return (
    <>
      <nav>
        {(Object.keys(tabs) as Page[]).map((key) => (
          <button
            key={key}
            aria-current={page === key ? 'page' : undefined}
            onClick={() => navigate(key)}
          >
            {tabs[key]}
          </button>
        ))}
      </nav>
      {page === 'scan' && <Scan profiles={profiles} done={done} />}
      {page === 'saved' && (
        <>
          {scan && <Summary scan={scan} open={open} />}
          <Lookup
            id={scan?.id}
            open={(id) => run(async () => done(await api.saved(id)))}
          />
        </>
      )}
      {page === 'report' && (
        <>
          <Lookup report id={report?.id} open={open} />
          {report && <Report report={report} />}
        </>
      )}
      {page === 'history' && history && (
        <History
          page={history}
          pair={pair}
          select={select}
          open={open}
          load={(offset) => navigate('history', offset)}
          compare={() => navigate('compare')}
        />
      )}
      {page === 'compare' && <Compare pair={pair} select={select} />}
      {page === 'rules' && <Rules ids={rules} />}
    </>
  )
}

function App() {
  const [docs, setDocs] = useState<Schema>()
  const [health, setHealth] = useState<Models['Health']>()
  const [session, setSession] = useState<{
    api: Api
    profiles: Models['Provider'][]
  }>()
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const run = useCallback<Run>(async (work, label = 'Загрузка…') => {
    setBusy(label)
    setError('')
    try {
      await work()
    } catch (e) {
      setError(
        e instanceof Error && !(e instanceof TypeError)
          ? e.message
          : 'Нет ответа от службы. Проверьте подключение.',
      )
    } finally {
      setBusy('')
    }
  }, [])
  useEffect(() => {
    run(async () => {
      const [health, schema] = await Promise.all([
        fetch('/health', { headers: { 'X-Cloud-Audit-UI': '1' } }),
        fetch('/openapi.json'),
      ])
      if (!health.ok || !schema.ok)
        throw new Error('Не удалось подключиться к API. Обновите страницу.')
      setHealth(await health.json())
      const docs: Schema = await schema.json()
      if (health.headers.get('X-Cloud-Audit-Session') === 'local') {
        const api = new Api(docs)
        setSession({ api, profiles: await api.providers() })
      } else {
        setDocs(docs)
      }
    })
  }, [run])
  return (
    <>
      <header>
        <div className="bar">
          <strong>Cloud Audit</strong>
          <span id="health" className={health ? 'ok' : ''}>
            {health
              ? 'Служба доступна · ' + health.version
              : busy
                ? 'Подключение…'
                : 'Служба недоступна'}
          </span>
          <a href="/docs" target="_blank" rel="noopener">
            Swagger ↗
          </a>
          {session && docs && (
            <button onClick={() => location.reload()}>Выйти</button>
          )}
        </div>
      </header>
      <main>
        <div inert={Boolean(busy)}>
          {session ? (
            <Session.Provider value={{ api: session.api, run }}>
              <Workspace profiles={session.profiles} />
            </Session.Provider>
          ) : (
            docs && (
              <form
                id="login"
                className="card"
                autoComplete="off"
                onSubmit={(event) => {
                  event.preventDefault()
                  if (!docs) return
                  const input = event.currentTarget.querySelector('input')!
                  const api = new Api(docs, input.value)
                  input.value = ''
                  run(async () =>
                    setSession({ api, profiles: await api.providers() }),
                  )
                }}
              >
                <small>ОБЪЕКТНОЕ ХРАНИЛИЩЕ S3</small>
                <h1>Вход в Cloud Audit</h1>
                <p>Для проверки бакетов укажите ключ службы Cloud Audit.</p>
                <label htmlFor="token">Ключ API</label>
                <input
                  id="token"
                  type="password"
                  required
                  pattern="[!-~]{32,}"
                  autoComplete="off"
                  placeholder="X-API-Key"
                />
                <p>
                  Введите токен без префикса. Он действует в этой вкладке до
                  выхода или обновления страницы.
                </p>
                <button className="primary" disabled={!docs}>
                  Подключиться
                </button>
              </form>
            )
          )}
        </div>
        <p role="status" id="message">
          {busy || error}
        </p>
      </main>
    </>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
