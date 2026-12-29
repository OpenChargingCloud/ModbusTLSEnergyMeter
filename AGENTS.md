# ModbusTLSEnergyMeter

The library of the OpenChargingCloud Modbus/TLS Energy Meter: one class,
`ModbusTLSEnergyMeter`, that a test, a service or another program can host
without starting a process. A simulated SunSpec meter that speaks Modbus only
over TLS (port 802), lets a peer do what the SunSpec role in its client
certificate allows, signs its readings and charging sessions (OCMF, Alfen),
keeps a signed log book, and can sit in front of a real meter (`Upstream/`).
It is the reference meter of
[Whitepapers → SecureModbus](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/SecureModbus).

## Where it builds

This repository does not build on its own. It references its neighbours as
siblings (`..\..\Hermod\`, `..\..\WWCP_Node\`, `..\..\Styx\`, `..\..\Norn\`,
`..\..\ChargyCore.NET\`), and they in turn reference theirs. It is built,
tested and pinned as the submodule `libs/ModbusTLSEnergyMeter` of
[ModbusTLSEnergyMeterCLI](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeterCLI),
whose `AGENTS.md`, solution and CI are the ones that count. There is no CI
here: a commit of this repository is judged by the CLI's CI once it is pinned
there.

From the CLI's root:

```sh
dotnet build ModbusTLSEnergyMeter.slnx --configuration Release
dotnet test libs/ModbusTLSEnergyMeter/ModbusTLSEnergyMeterTests/ModbusTLSEnergyMeterTests.csproj --configuration Release --no-build
```

The build runs `npm ci` and `npm run build` in `ModbusTLSEnergyMeter/Frontend/`
(the lock file decides whether `npm ci` runs again);
`-p:SkipFrontendBuild=true` reuses its `dist/`. In that directory:
`npm run typecheck`, `npm run typecheck:test`, `npm test`. Node 22.15 or newer.

## Orientation

- `README.md` - what the meter does, in full: the registers, roles, signing in,
  the JSON API, the web interface, certificates, signed meter values, the
  session model 64900 (start, stop, tariff change), the log, the command line,
  name resolution and the time, and "What it does not do yet". Read the section
  you are about to change, and change it with the code.
- `ModbusTLSEnergyMeter.cs` and its partial files (`.Accounts`, `.Audit`,
  `.Certificates`, `.LogFiles`, `.MeterReaders`, `.Readings`, `.State`,
  `.Upstream`) - the meter itself.
- `Signing/` - the meter's keys, OCMF and Alfen, the session model and its
  backend, the SunSpec chain.
- `HTTPAPI/` - the JSON API under `/api/v1`; `CommandLine/` - the commands of
  the prompt (local and over SSH), `MeterCLI` and the systemd unit;
  `Certificates/` - the demo PKI, client roots, which certificate a listener
  shows; `Upstream/` - reading a real meter behind this one;
  `MeterReaders/` - the SunSpec login groups.
- `Frontend/` - TypeScript, SCSS, lit-html, webpack. `src/pages/` holds the
  meter's own pages, each with a `.test.ts` beside it. Everything under
  `@node/*` is the frontend every node shares, in WWCP_Node
  (`../../../WWCP_Node/Frontend/src/`): change it there, not here.
- `ModbusTLSEnergyMeterTests/` - NUnit. `MeterConformance.cs` runs the
  WWCP_Node_TestKit suite every node must pass; `SourceRulesTests.cs` holds
  this repository's C# to the kit's source rules.

Accounts, roles, the certificate store, the log, SSH, DNS and the time servers
are WWCP_Node's; Modbus/TLS, HTTP, SSH and TLS are Hermod's. When the meter
needs something there that another node could need too, it belongs there - in
that repository, committed and pushed first - and not as a copy here.

## Ground rules

- **English everywhere** - code, comments, docs, commit messages. Docs and
  comments explain *why*, in plain sentences. Every C# file carries the AGPL
  header the others carry.
- **Namespace `cloud.charging.open.EnergyMeters.ModbusTLS`**, with `.Signing`,
  `.HTTPAPI`, `.Upstream`, `.CommandLine`, `.Tests`. Nullable enabled; the
  library and its tests build without warnings.
- **Tests**: NUnit with `Assert.That` only, never `ClassicAssert`;
  NUnit.Analyzers is on. Ports come from `TestPorts.Free()`
  (WWCP_Node_TestKit), never fixed ones: several test runs share a machine.
  A behaviour that changes gets a test that was red before the change.
  None of them goes out to the internet; keep it that way.
- **A meter is metrology.** A counter may come back low after a hard stop,
  never high. A signed document is never re-signed or altered after the fact;
  a lost pagination counter leaves a visible gap rather than reusing a number.
  Signing key, account and energy changes go into the metrological log book.
- **Secrets stay secret.** No password, private key, API key or session in a
  log line, an exception message, `ToString()` or a test's output. The first
  start writes its password to `first-start.txt` (owner-only), nowhere else.
  Key and PKI directories a test makes are deleted when it ends.
- **Cryptography as the platforms allow it.** OCMF is not signed with
  secp192r1 (Chargy leaves it unverified). Windows' TLS cannot present P-521
  by default, and .NET cannot hold an Ed448 or ML-DSA private key for TLS: the
  meter keeps such certificates and says why it cannot show them.
- **Standards are read, never copied.** ISO and IEC texts are not quoted at all;
  cite clause numbers and say it in your own words.
- **Dependencies**: no new NuGet or npm packages without a reason in the
  commit. Within-range updates are routine; a major version (TypeScript 7,
  sass 2, webpack-cli 8) is its own change, deliberately made.
- **Both platforms.** Every change is meant to work on Windows and on Linux;
  a test that cannot run on one says so with an `Assume` or a platform
  attribute, rather than failing.
- **"What it does not do yet" stays honest.** A limit that is lifted leaves the
  list; one that is found joins it.
