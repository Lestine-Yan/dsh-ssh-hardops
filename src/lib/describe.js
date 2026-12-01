// manifest 元数据读取：经 guard 通道取一次 describe，进程内按项目缓存。
// readManifest 由调用方注入，本模块不碰传输层，便于离线单测。

const DEFAULT_TTL_SEC = 60

export function createManifestReader({ readManifest, ttlSec = DEFAULT_TTL_SEC, now = () => Date.now() }) {
  const ttlMs = Math.max(0, Number(ttlSec) || 0) * 1000
  const cache = new Map()

  function fresh(entry) {
    return ttlMs > 0 && entry !== undefined && entry.value !== undefined && now() - entry.at < ttlMs
  }

  async function get(project) {
    const cached = cache.get(project)
    if (fresh(cached)) return cached.value
    if (cached !== undefined && cached.pending !== undefined) return cached.pending
    const pending = (async () => {
      try {
        const value = await readManifest(project)
        cache.set(project, { at: now(), value })
        return value
      } catch (error) {
        cache.delete(project)
        throw error
      }
    })()
    cache.set(project, { at: now(), pending })
    return pending
  }

  function invalidate(project) {
    cache.delete(project)
  }

  return { get, invalidate, clear: () => cache.clear() }
}
