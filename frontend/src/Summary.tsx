import { useEffect, useState } from 'react'
import { Raw, status, useSession } from './common'
import type { Models } from './api'

const labels: Record<string, string> = {
  list: 'Список объектов',
  read: 'Чтение',
  allowed: 'Доступ разрешён',
  denied: 'Доступ запрещён',
  not_found: 'Не найдено',
  error: 'Ошибка',
  not_tested: 'Не проверялось',
  unverified: 'Не подтверждено',
  critical: 'Критический',
  high: 'Высокий',
  medium: 'Средний',
  low: 'Низкий',
  none: 'Нет',
  unknown: 'Не определён',
  external_probe_failed: 'Ошибка внешней проверки.',
  internal_audit_failed: 'Не удалось провести внутренний аудит.',
  internal_storage_failed: 'Не удалось сохранить внутренний отчёт.',
  internal_object_listing_failed:
    'Не удалось получить список объектов с ключами S3.',
  anonymous_object_listing_failed:
    'Список объектов без ключей получить не удалось.',
  internal_object_listing_limited:
    'Проверена только часть объектов по заданному лимиту.',
  anonymous_object_listing_limited:
    'Список объектов ограничен заданным лимитом.',
}
const text = (value: string) => labels[value] ?? value

export function useRuleTitle() {
  const { api } = useSession()
  const rows = api.docs.paths['/rules'].get.description
    .split('\n')
    .map((line) => line.split('|'))
  return (id: string) =>
    rows
      .find((row) => row[1]?.replaceAll('\x60', '').trim() === id)?.[2]
      ?.trim() || id
}

function Checks({
  rows,
  title,
}: {
  rows: Models['Finding'][] | Models['ReportFinding'][]
  title: string
}) {
  const rule = useRuleTitle()
  if (!rows.length) return null
  return (
    <section>
      <h3>{title}</h3>
      <table className="checks">
        <thead>
          <tr>
            <th>Правило</th>
            <th>Результат</th>
            <th>Риск</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.rule_id}>
              <td>{rule(row.rule_id)}</td>
              <td>
                <span className="badge" data-state={row.status}>
                  {status(row.status)}
                </span>
              </td>
              <td>
                {text(row.risk.level)}
                {row.risk.score != null && row.risk.score > 0 && (
                  <div>{row.risk.score}/9</div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

function Internal({ id }: { id: string }) {
  const { api } = useSession()
  const [report, setReport] = useState<Models['ReportResponse'] | null>()
  useEffect(() => {
    let active = true
    api.report(id).then(
      (r) => {
        if (active) setReport(r)
      },
      () => {
        if (active) setReport(null)
      },
    )
    return () => {
      active = false
    }
  }, [id, api])
  if (report === null)
    return (
      <p className="warn">
        Не удалось загрузить внутренние правила. Попробуйте открыть отчёт
        отдельно.
      </p>
    )
  return report ? (
    <Checks rows={report.results} title="Внутренние правила" />
  ) : (
    <p>Загружаем внутренние правила…</p>
  )
}

function Bucket({
  bucket: b,
  open,
}: {
  bucket: Models['BucketResponse']
  open: (id: string) => void
}) {
  const rule = useRuleTitle()
  // Старые версии API включали также пропущенные пробы записи и удаления.
  const probes = (b.external?.probes ?? []).filter(
    (p) => p.operation === 'list' || p.operation === 'read',
  )
  const findings = (b.external_findings ?? []).filter(
    (f) => f.rule_id === 'anonymous-list' || f.rule_id === 'anonymous-read',
  )
  const id = b.internal_report_id
  return (
    <section className="card bucket">
      <h2>{b.bucket}</h2>
      <p>
        Внешняя проверка — {status(b.external_status)} · Внутренняя —{' '}
        {status(b.internal_status)}
      </p>
      {[...(b.errors ?? []), ...(b.limitations ?? [])].map((note) => (
        <p className="warn" key={note}>
          {text(note)}
        </p>
      ))}
      {b.advice.map((a) => (
        <section className="advice" data-state={a.status} key={a.rule_id}>
          <b>
            {status(a.status)} · {rule(a.rule_id)}
          </b>
          <p>{a.problem}</p>
          {!!a.objects?.length && (
            <>
              <b>Доступные объекты</b>
              <ul>
                {a.objects.map((name) => (
                  <li key={name}>
                    <code>{name}</code>
                  </li>
                ))}
              </ul>
            </>
          )}
          <details>
            <summary>Как исправить</summary>
            <p>{a.fix}</p>
            <b>Как проверить</b>
            <p>{a.verify}</p>
          </details>
        </section>
      ))}
      <h3>Анонимные запросы</h3>
      {!probes.some(
        (p) => p.operation === 'read' && p.outcome !== 'not_tested',
      ) && <p className="warn">Чтение отдельных объектов не проверялось.</p>}
      {probes.map((p, i) => (
        <div className="probe" key={i}>
          <div>
            {text(p.operation)}{' '}
            {p.operation === 'read' && <code>{p.target}</code>}
          </div>
          <span className="badge" data-state={p.outcome}>
            {text(p.outcome)}
            {p.http_status != null && ' · HTTP ' + p.http_status}
          </span>
        </div>
      ))}
      <Checks rows={findings} title="Внешние правила" />
      {id && (
        <>
          <Internal id={id} key={id} />
          <button onClick={() => open(id)}>Открыть отчёт</button>
        </>
      )}
    </section>
  )
}

export function Summary({
  scan: s,
  open,
}: {
  scan: Models['ScanResponse']
  open: (id: string) => void
}) {
  const risks = s.buckets.reduce(
    (n, b) => n + b.advice.filter((a) => a.status === 'potential_risk').length,
    0,
  )
  return (
    <>
      <div className="card">
        <h1 className={s.incomplete ? 'warn' : ''}>
          {s.incomplete ? 'Неполный результат' : 'Аудит завершён'}
        </h1>
        <p>
          {s.authenticated ? 'Полный аудит' : 'Внешняя проверка'} ·{' '}
          {s.namespace}
        </p>
        <p>
          Внешняя проверка охватывает список и чтение объектов. Права на запись
          и удаление оцениваются по политикам и ACL в составе восьми правил
          полного аудита с ключами S3.
        </p>
        <div className="metrics">
          <div>
            <b>{s.summary.buckets_checked}</b>Бакетов
          </div>
          <div>
            <b>{s.summary.violations}</b>Нарушений
          </div>
          <div>
            <b>{risks}</b>Возможных рисков
          </div>
        </div>
        {s.errors?.map((error) => (
          <p key={error} className="warn">
            {text(error)}
          </p>
        ))}
        <p>
          {' '}
          ID сводки · <code>{s.id}</code>
        </p>
      </div>
      {s.buckets.map((b) => (
        <Bucket key={b.bucket} bucket={b} open={open} />
      ))}
      <Raw data={s} title="Технические данные" />
    </>
  )
}
