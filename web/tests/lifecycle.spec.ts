import { test, expect, Page } from "@playwright/test";
async function login(page: Page, user: string) {
  await page.goto("/");
  await page.getByLabel("Account").selectOption(user);
  await page.getByLabel("Password").fill("DemoPass!2026");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}
test("operator enrolls, admin approves, operator authenticates and accesses a document", async ({
  browser,
}) => {
  const operator = await browser.newContext({ ignoreHTTPSErrors: true });
  const administrator = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await operator.newPage(),
    admin = await administrator.newPage();
  const name = "Browser scenario " + Date.now();
  await login(page, "partner-a");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByRole("button", { name: "Generate key & submit" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  await login(admin, "admin");
  await admin.getByRole("button").filter({ hasText: name }).click();
  await admin
    .getByRole("button", { name: "Approve & issue certificate" })
    .click();
  await expect(admin.getByText("active", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page
    .getByRole("button", { name: "Register client", exact: true })
    .click();
  await expect(page.getByText("Registered", { exact: true })).toBeVisible();
  await page
    .getByRole("button", { name: "Request token", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Read documents" }),
  ).toBeEnabled();
  await page.getByRole("button", { name: "Read documents" }).click();
  await expect(
    page.locator("pre").filter({ hasText: "Example retention policy" }),
  ).toBeVisible();
  await admin.getByRole("button", { name: "Suspend", exact: true }).click();
  await expect(admin.getByText("suspended", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Read documents" }).click();
  await expect(page.getByRole("alert")).toContainText("suspended");
  await operator.close();
  await administrator.close();
});
