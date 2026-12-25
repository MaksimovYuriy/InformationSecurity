import { reasonText } from './comparison'
import { FindingStatus } from './FindingStatus'
import { useRuleTitle } from './Summary'
import { useState } from 'react'
import { Heading, IdField, Raw, status, useSession } from './common'
import type { Models } from './api'

function Finding({ row }: { row: Models['ReportFinding'] }) {
  const rule = useRuleTitle()
  return (
    <article>
      <h3>{rule(row.rule_id)}</h3>
      <FindingStatus row={row} />
      {row.advice ? (
        <>
          <p>{row.advice.problem}</p>
          <b>Как исправить</b>
          <p>{row.advice.fix}</p>
          <b>Как проверить</b>
          <p>{row.advice.verify}</p>
        </>
      ) : (
        row.explanation_ru && <p>{row.explanation_ru}</p>
      )}
      <details>
        <summary>Риск и доказательства</summary>
        <p>
          Уровень риска — {status(row.risk.level)}
          {row.risk.score != null && ` · ${row.risk.score}/9`}
        </p>
        {!!row.evidence_ru?.length && (
          <table className="checks">
            <thead>
              <tr>
                <th>Источник данных</th>
                <th>Результат</th>
              </tr>
            </thead>
            <tbody>
              {row.evidence_ru.map((item, i) => (
                <tr key={i}>
                  <td>{item.source}</td>
                  <td>{item.result}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <Raw data={row} />
      </details>
    </article>
  )
}

export function Report({ report: r }: { report: Models['ReportResponse'] }) {
  const { api, run } = useSession()
  async function download() {
    const md = await api.markdown(r.id)
    const link = document.createElement('a')
    link.href = URL.createObjectURL(new Blob([md], { type: 'text/markdown' }))
    link.download = r.id + '.md'
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  }
  return (
    <div className="card">
      <h2>{r.resource.name}</h2>
      <p>
        Сбор — {status(r.collection_status)} · Оценка —{' '}
        {status(r.evaluation_status)}
      </p>
      {!!r.limitations_ru?.length && (
        <details className="report-limits">
          <summary>Ограничения проверки ({r.limitations_ru.length})</summary>
          <ul>
            {r.limitations_ru.map((note, i) => (
              <li key={i}>{note}</li>
            ))}
          </ul>
        </details>
      )}
      <button onClick={() => run(download)}>Скачать Markdown</button>
      {r.results.map((row) => (
        <Finding key={row.rule_id} row={row} />
      ))}
      <Raw data={r} />
    </div>
  )
}

export function Lookup({
  report,
  id,
  open,
}: {
  report?: boolean
  id?: string
  open: (id: string) => void
}) {
  const { api } = useSession()
  const path = report ? '/reports/{report_id}' : '/scans/{scan_id}'
  const name = report ? 'report_id' : 'scan_id'
  return (
    <form
      className="card"
      onSubmit={(event) => {
        event.preventDefault()
        open(String(new FormData(event.currentTarget).get(name)))
      }}
    >
      <Heading path={path} />
      <IdField
        key={id}
        name={name}
        title={report ? 'ID отчёта' : 'ID сводки'}
        hint={api.docs.paths[path].get.parameters[0].description}
        value={id}
      />
      <button className="primary">
        {report ? 'Открыть отчёт' : 'Открыть сводку'}
      </button>
    </form>
  )
}

type Pair = Models['Comparison']
type Selection = { pair: Pair; select: (pair: Pair) => void }
const keys = ['before_id', 'after_id'] as const
const titles = { before_id: 'До', after_id: 'После' }

export function History({
  pair,
  select,
  page,
  load,
  open,
  compare,
}: Selection & {
  page: Models['HistoryPage']
  load: (offset: number) => void
  open: (id: string) => void
  compare: () => void
}) {
  return (
    <div className="card">
      <Heading path="/history" />
      <b>Всего записей — {page.total}</b>
      {page.entries.map((row, i) => (
        <article key={row.id ?? i}>
          <h3>
            {row.resource?.name || 'Без бакета'} · {status(row.run_status)}
          </h3>
          <p>
            {new Date(row.observed_at || row.recorded_at).toLocaleString(
              'ru-RU',
            )}{' '}
            · {row.resource_namespace}
          </p>
          <p>{row.id}</p>
          {row.id && (
            <div className="row">
              <button onClick={() => open(row.id!)}>Открыть отчёт</button>
              {keys.map((key) => (
                <button
                  key={key}
                  aria-pressed={pair[key] === row.id}
                  onClick={() => select({ ...pair, [key]: row.id })}
                >
                  {titles[key]}
                </button>
              ))}
            </div>
          )}
        </article>
      ))}
      <article className="row">
        {page.offset > 0 && (
          <button onClick={() => load(page.offset - page.limit)}>Назад</button>
        )}
        {page.offset + page.limit < page.total && (
          <button onClick={() => load(page.offset + page.limit)}>Далее</button>
        )}
        <button onClick={compare}>К сравнению</button>
      </article>
      <Raw data={page} />
    </div>
  )
}

export function Compare({ pair, select }: Selection) {
  const { api, run } = useSession()
  const rule = useRuleTitle()
  const [result, setResult] = useState<Models['ReportComparison']>()
  const fields = api.docs.components.schemas.Comparison.properties
  return (
    <>
      <form
        className="card"
        onSubmit={(event) => {
          event.preventDefault()
          const data = new FormData(event.currentTarget)
          const ids = {
            before_id: String(data.get('before_id')),
            after_id: String(data.get('after_id')),
          }
          select(ids)
          setResult(undefined)
          run(async () => setResult(await api.compare(ids)))
        }}
      >
        <Heading path="/reports/compare" />
        {keys.map((key) => (
          <IdField
            key={key}
            name={key}
            title={titles[key]}
            hint={fields[key].description}
            value={pair[key]}
          />
        ))}
        <button className="primary">Сравнить</button>
      </form>
      {result && (
        <div className="card">
          <h2>
            {result.comparable ? 'Отчёты сопоставимы' : 'Отчёты несопоставимы'}
          </h2>
          {result.reasons.map((reason) => (
            <p key={reason}>{reasonText(reason)}</p>
          ))}
          {result.changes.map((c) => (
            <article key={c.rule_id}>
              <b>
                {rule(c.rule_id)} · {status(c.change)}
              </b>
              <p>{reasonText(c.reason)}</p>
            </article>
          ))}
          <Raw data={result} />
        </div>
      )}
    </>
  )
}

export function Rules({ ids }: { ids: string[] }) {
  const { api } = useSession()
  const description = api.docs.paths['/rules'].get.description
  const title = useRuleTitle()
  return (
    <div className="card">
      <Heading path="/rules" />
      {ids.map((id) => (
        <article key={id}>
          <b>{title(id)}</b>
          <p>
            <code>{id}</code>
          </p>
        </article>
      ))}
      <p>{description.split('\n').at(-1)}</p>
    </div>
  )
}
