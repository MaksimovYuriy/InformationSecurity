import { useEffect, useState, type FormEvent } from 'react'
import { Heading, useSession } from './common'
import type { Models } from './api'

export function Scan({
  profiles,
  done,
}: {
  profiles: Models['Provider'][]
  done: (s: Models['ScanResponse']) => void
}) {
  const { api, run } = useSession()
  const [profile, setProfile] = useState(profiles[0])
  const [names, setNames] = useState<string[]>([])
  const [full, setFull] = useState(false)
  const { ScanRequest, Credentials } = api.docs.components.schemas
  const fields = ScanRequest.properties
  const limit = fields.max_objects
  const op = api.docs.paths['/scans'].post
  const examples = op.requestBody.content['application/json'].examples
  const hints = op.description.split('\n- **')
  useEffect(() => {
    setNames([])
    run(async () => setNames(await api.buckets(profile.provider)))
  }, [profile, api, run])
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    run(async () => {
      const buckets = data.getAll('buckets').map(String)
      if (!buckets.length || buckets.length > fields.buckets.maxItems)
        throw new Error(fields.buckets.description)
      const body: Models['ScanRequest'] = {
        provider: profile.provider,
        buckets,
        max_objects: Number(data.get('max_objects')),
      }
      if (full) {
        body.credentials = {
          access_key_id: String(data.get('access_key_id')),
          secret_access_key: String(data.get('secret_access_key')),
        }
        form
          .querySelectorAll<HTMLInputElement>('input[type=password]')
          .forEach((input) => (input.value = ''))
      }
      done(await api.scan(body))
    }, 'В процессе')
  }
  return (
    <form className="card" autoComplete="off" onSubmit={submit}>
      <Heading path="/scans" />
      <label htmlFor="provider">Профиль S3</label>
      <select
        id="provider"
        value={profile.provider}
        onChange={(e) => setProfile(profiles[e.target.selectedIndex])}
      >
        {profiles.map((p) => (
          <option key={p.provider}>{p.provider}</option>
        ))}
      </select>
      <p>
        {profile.endpoint} · {profile.region}
      </p>
      <h3>Бакеты</h3>
      <div className="grid">
        {names.map((name) => (
          <label className="choice" key={name}>
            <input type="checkbox" name="buckets" value={name} /> {name}
          </label>
        ))}
      </div>
      <p>{fields.buckets.description}</p>
      <div className="grid">
        <div>
          <label htmlFor="mode">Режим проверки</label>
          <select
            id="mode"
            onChange={(e) => setFull(e.target.value === 'full')}
          >
            <option value="external">{examples.external.summary}</option>
            <option value="full">{examples.full.summary}</option>
          </select>
        </div>
        <div>
          <label htmlFor="max_objects">Объектов на бакет</label>
          <input
            id="max_objects"
            type="number"
            name="max_objects"
            required
            min={limit.minimum}
            max={limit.maximum}
            defaultValue={limit.default}
          />
          <p>{limit.description}</p>
        </div>
      </div>
      {full && (
        <>
          <p>{fields.credentials.description}</p>
          {Object.entries(Credentials.properties).map(([key, def]) => (
            <div key={key}>
              <label htmlFor={key}>
                {key === 'access_key_id'
                  ? 'Идентификатор ключа S3'
                  : 'Секретный ключ S3'}
              </label>
              <input
                type="password"
                name={key}
                id={key}
                required
                maxLength={def.maxLength}
                pattern="[!-~]+"
              />
              <p>{def.description}</p>
            </div>
          ))}
        </>
      )}
      <p>{hints[full ? 2 : 1]?.split('\n')[0].replaceAll('**', '')}</p>
      <button className="primary">Запустить аудит</button>
    </form>
  )
}
