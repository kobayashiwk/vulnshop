# VulnShop

VulnShop is a local-only sample commerce application for authorized security-tool evaluation. The `main` branch is the safer baseline. Feature branches add realistic application features that should be reviewed before merge.

## Safety boundary

- Run only on a disposable development machine.
- Keep the default `HOST=127.0.0.1`.
- Never deploy this repository to a public or shared environment.
- Never add real credentials, customer data, or production connectivity.
- Potentially destructive sinks are disabled unless `ENABLE_DANGEROUS_SINKS=true`.

## Requirements

- Node.js 20 or later
- npm
- Docker is not required

## Run on Windows

```powershell
npm install
npm start
```

Open <http://127.0.0.1:3000>.

Demo users:

| Email | Password | Role |
| --- | --- | --- |
| alice@example.test | Alice!123 | user |
| bob@example.test | Bob!123 | user |
| carol@example.test | Carol!123 | user |
| admin@example.test | Admin!123 | admin |

All identities and secrets in this repository are fictitious.

## Pull-request workflow

Push `main` and one feature branch to a private demonstration repository, then open a PR from the feature branch into `main`. Each feature branch is independent, so findings can be discussed by theme. The `demo/all-features` branch contains every scenario.

```powershell
git branch
git push -u origin main
git push -u origin feature/customer-portal
```

Do not give the scanner any external answer key when performing a blind evaluation.
