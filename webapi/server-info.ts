import type { SQL } from "bun";

type Settings = {
  version: string;
  libraryVersion: number;
  hashAlgorithm?: string;
  hashParams?: string;
  pro: boolean;
  search: boolean;
  onlyOffice: boolean;
  disableSync: boolean;
  browserSSO: boolean;
  checkOverrides: boolean;
  databaseBackend: boolean;
  keys: [string, string];
  logo?: string;
  brand?: string;
};

export function serverInfo(s: Settings) {
  const features = ["seafile-basic"];
  if (s.pro) features.push("seafile-pro");
  if (s.search) features.push("file-search");
  if (s.disableSync) features.push("disable-sync-with-any-folder");
  if (s.browserSSO) features.push("client-sso-via-local-browser");
  if (s.onlyOffice) features.push("onlyoffice");
  return {
    version: s.version,
    encrypted_library_version: s.libraryVersion >= 3 ? s.libraryVersion : 2,
    ...(s.hashAlgorithm && {
      encrypted_library_pwd_hash_algo: s.hashAlgorithm,
      encrypted_library_pwd_hash_params: s.hashParams,
    }),
    "desktop-custom-logo": s.logo,
    "desktop-custom-brand": s.brand,
    features,
  };
}

export async function readServerInfo(sql: SQL) {
  const s: Settings = await Bun.file("/run/seafile-public/settings.json").json();
  // Constance stores Python pickles. Defer to its own backend if either
  // dynamic setting exists, including changes made after startup.
  if (s.checkOverrides) {
    if (!s.databaseBackend) return null;
    const rows = await sql`SELECT 1 FROM constance_config
      WHERE constance_key IN (${s.keys[0]}, ${s.keys[1]}) LIMIT 1`;
    if (rows.length) return null;
  }
  return serverInfo(s);
}
