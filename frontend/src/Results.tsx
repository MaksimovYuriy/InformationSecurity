import { useState } from 'react'
import { Heading, IdField, Raw, status, useSession } from './common'
import type { Models } from './api'

function Finding({
  row,
}: {
  row: Models['BucketAdvice'] | Models['ReportFinding']
}) {
  const advice = 'problem' in row ? row : row.advice
  return (
    <article>
      <b>
        {row.rule_id} · {status(row.status)}
      </b>
      <p>{advice?.problem ?? ('explanation' in row && row.explanation)}</p>
      {'objects' in row &&
        row.objects?.map((key) => (
          <p key={key}>
            <code>{key}</code>
          </p>
        ))}
      {advice && (
        <>
          <b>Как исправить</b>
          <p>{advice.fix}</p>
          <b>Как проверить</b>
          <p>{advice.verify}</p>
        </>
      )}
      {'risk' in row && <Raw data={row} title="Риск и доказательства" />}
    </article>
  )
}

function Notes({
  row,
}: {
  row: { errors?: string[]; limitations?: string[] }
}) {
  return [...(row.errors ?? []), ...(row.limitations ?? [])].map((note, i) => (
    <p key={i} className="warn">
      {note}
    </p>
  ))
}

export function Summary({
  scan: s,
  open,
}: {
  scan: Models['ScanResponse']
  open: (id: string) => void
}) {
  return (
    <div className="card">
      <h2 className={s.incomplete ? 'warn' : ''}>
        {s.incomplete ? 'Неполный результат' : 'Аудит завершён'}
      </h2>
      <p>
        Проверено бакетов — {s.summary.buckets_checked} · Нарушений —{' '}
        {s.summary.violations}
      </p>
      <p>Сохраните ID сводки для повторного открытия</p>
      <code>{s.id}</code>
      <Notes row={s} />
      {s.buckets.map((b) => (
        <article key={b.bucket}>
          <h2>{b.bucket}</h2>
          <p>
            Внешняя проверка — {status(b.external_status)} · Внутренняя —{' '}
            {status(b.internal_status)}
          </p>
          <Notes row={b} />
          {b.internal_report_id && (
            <button onClick={() => open(b.internal_report_id!)}>
              Открыть отчёт
            </button>
          )}
          {b.advice.map((row) => (
            <Finding key={row.rule_id} row={row} />
          ))}
          <Raw data={b} title="Подробности проверки" />
        </article>
      ))}
      <Raw data={s} />
    </div>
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
      <Notes row={r} />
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
            {row.observed_at || row.recorded_at} · {row.resource_namespace}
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
            <p key={reason}>{reason}</p>
          ))}
          {result.changes.map((c) => (
            <article key={c.rule_id}>
              <b>
                {c.rule_id} · {status(c.change)}
              </b>
              <p>{c.reason}</p>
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
  const rows = description.split('\n').map((line) => line.split('|'))
  return (
    <div className="card">
      <Heading path="/rules" />
      {ids.map((id) => (
        <article key={id}>
          <b>
            {
              rows.find(
                (row) => row[1]?.replaceAll('\x60', '').trim() === id,
              )?.[2]
            }
          </b>
          <p>
            <code>{id}</code>
          </p>
        </article>
      ))}
      <p>{description.split('\n').at(-1)}</p>
    </div>
  )
}
