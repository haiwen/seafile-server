import { expect, test } from "bun:test";
import { filesApp } from "./files";

test("without exported settings every route falls back and nothing is queried", async () => {
  const sql = (() => { throw new Error("queried"); }) as never;
  const id = "0".repeat(8) + "-0000-4000-8000-" + "0".repeat(12);
  for (const path of [`/lib/${id}/file/a.txt`, `/lib/${id}/file/a.txt?dl=1`, `/lib/${id}/file/%zz`, `/repo/${id}/raw/a`,
    `/repo/${id}/${"a".repeat(40)}/download/?p=/a`, "/session", "/other"]) {
    const response = await filesApp(sql).request(path, {}, { timeout() {} } as never);
    expect([path, response.status]).toEqual([path, 418]);
  }
});
