# ModbusTLSEnergyMeter

![The EV charging test environment, the energy meter (EM) highlighted](docs/EVChargingTestEnvironment.svg)

A simulated three-phase energy meter that speaks **Modbus/TLS** (*mbaps*, the
registered port 802) and nothing else: there is no plaintext listener, every
peer must present a client certificate, and what that peer may do is decided by
the **SunSpec role** carried in an X.509v3 extension of its certificate.

This is the library. It is one class - `ModbusTLSEnergyMeter` - that a test, a
service or another program can host without starting a process:

```csharp
await using var meter = new ModbusTLSEnergyMeter(
                            SerialNumber:       "EnergyMeter01",
                            ServerPfxPath:      "pki/server.pfx",
                            ServerPfxPassword:  "demo",
                            ClientCACertPath:   "pki/issuing-clients-ca.crt",
                            MeterMode:          SunSpecMeterMode.ImportOnly,
                            HTTPS:              true
                        );

await meter.StartAsync();
```

Nothing listens until `StartAsync`, everything it does is said through its
`ILogger` and its properties, and `DisposeAsync` gives both listeners back.
[ModbusTLSEnergyMeterCLI](../../README.md) is the command line around this, and
is the shortest way to try any of what follows.

It is meant to stand in for the meters that
[ChargingStationCLI](https://github.com/OpenChargingCloud/ChargingStationCLI) and
[LocalControllerCLI](https://github.com/OpenChargingCloud/LocalControllerCLI)
need for their own use cases.


## Two doors

Modbus/TLS is what a charging station or a local controller speaks to this
meter, and what a peer may do there is decided by the role in its client
certificate - a machine-to-machine decision, made per request, with no notion of
a person. The HTTP side is where a person signs in to see and change what the
meter is, and what they may do is decided by the groups their account is in.

Neither one's rights are expressible in the other's vocabulary, which is why
there are two ports and not one.


## In front of another meter

Without being told otherwise this meter measures with its own simulation. Told
to, it stands in front of another meter - any SunSpec meter, over plain Modbus/TCP
or over Modbus/TLS - and measures with that one: every request a client asks is
passed on to it, and what this meter adds sits behind that meter's models. The
[session model](#over-modbus-the-session-model) is then what turns a meter that
only counts into one that signs charging sessions, with the energy the meter
behind it counted.

It is said in the `upstream` section of the configuration file, or on the
**Upstream** page, which writes the same section and takes effect at once:

```json
"upstream": { "host": "10.0.0.7", "port": 802, "unit": 1, "tls": true,
              "identity": "3f2a9c1d0b7e6a55", "trustOnFirstUse": "certificate" }
```

| | |
|---|---|
| `host` | its name or address; empty or no section for none |
| `port` | 502 for Modbus/TCP, 802 for Modbus/TLS by default |
| `unit` | its unit address, 1 by default - a client's unit address is not passed on |
| `tls` | Modbus/TLS rather than plain Modbus/TCP |
| `identity` | over TLS, the TLS identity of the certificate store it is shown, which has to carry a SunSpec role; without one, the identity with the least role that may read |
| `certificateFingerprint`, `rootFingerprint`, `trustOnFirstUse`, `onMismatch` | over TLS, what its certificate is held to, as for a time server |

Over TLS its certificate has to be issued for the host it is reached at and chain
to a root of the machine or a TLS root of the store for `upstream`; beyond that
it is held to what its section says, and a certificate or a root is learned the
first time it is believed where `trustOnFirstUse` says so. The certificate store
keeps TLS identities for this alone.

What cannot be passed on is answered as a gateway answers it: `0A` where the
meter behind cannot be reached or is not believed, `0B` where it was reached and
did not answer. Connecting again is tried at most every three seconds. Its
registers are its own and nothing about them is known here, so a write passed on
to it needs `NetworkAdministratorSunSpec`; the session model's command and
parameters stay commanded.

While it stands in front of another meter the **Meter** page shows that meter's
readings, which meter that is and how reaching it goes; there is no meter mode
and nothing to clear, both answered with 409. A document it signs names it as
the gateway (`GI`, `GS`, `GV`) and the meter behind as the meter (`MV`, `MM`,
`MS`, `MF`), from that meter's common model.

## What it simulates

A site with a load and a photovoltaic generator, and the meter reads whichever
part of it the **mode register** says it is in front of:

| Mode | 40094 | Where the meter sits | What it reads |
|------|:-----:|----------------------|---------------|
| `net`    | 0 | at the grid connection point | load minus generation: signed power, both counters move |
| `import` | 1 | in front of a load - what a charging station's meter is | power never negative, only `TotWhImp` moves |
| `export` | 2 | in front of a generator | power never positive, only `TotWhExp` moves, and zero at night |

**Sign convention**, which all of that rests on: positive real power is energy
flowing *into* the site (imported, the meter running forwards), negative is
energy flowing out of it (exported). The currents are magnitudes and stay
positive either way, the way a real meter reports them - the direction is in the
sign of the power alone. `A` is the total AC current, which is the three phases
added up; `PhV` is their average.

Both energy counters only ever grow, as a meter's do. Whichever way power is
flowing at the moment adds to one of them, and nothing subtracts from either.
What is added is what the reading says: after a step the counter has grown by
exactly `|W| × Δt`, the remainder of a step carried rather than truncated -
otherwise a 1200 W load, which is a third of a watt-hour per second, would be
lost entirely to a counter that can only add whole ones.

The load and the generation follow the time of day, so a meter left running
looks like a day: quiet at night, exporting around noon. `SimulatedDayLength`
compresses that day for a demo - it only speeds up those two curves, never the
counters, which always count real seconds so that anything watching in real time
can check them against the power it is reading.

The mode can be changed through either door, and both end up in the log the same
way: a Modbus client writes register 40094 with the role for it, or a person
uses `PUT /api/v1/meter/mode` and the web page over it. A value that is not one
of the three leaves the register as it was - a Modbus write can only be answered
with "illegal address", which would be a lie, so reading the register back and
finding the old mode is the older and plainer way of being told no.

The simulation lives in Hermod's `SunSpecMeterDevice`, which is also where it
can be stepped by hand (`Advance`) rather than by its own background task.


## The registers

SunSpec Common Model 1 followed by a subset of Meter Model 213, based at 40000:

| Address | Contents |
|---------|----------|
| 40000 - 40001 | `SunS` marker |
| 40002 - 40069 | Common Model 1: manufacturer, model, options, version, serial |
| 40068 | unit address - **protected** |
| 40070 - 40071 | Meter Model 213 header, id and length |
| 40072 - 40076 | current: total, L1, L2, L3, scale factor (-2) |
| 40077 - 40081 | voltage: average, L1, L2, L3, scale factor (-1) |
| 40082 - 40083 | frequency, scale factor (-2) |
| 40084 - 40088 | power: total, L1, L2, L3, scale factor (0) - signed |
| 40089 - 40093 | energy exported, energy imported, scale factor (0) |
| 40094 | meter mode - **commanded**, `0` net, `1` import only, `2` export only |
| 40095 | reset energy - **commanded**, write `0xCAFE` to clear both counters |
| 40096 - 51259 | the session model, 64900 - see [Over Modbus](#over-modbus-the-session-model) |
| 51248 - 51249 | end-of-models marker |

Everything not marked is read-only; a write to it is refused whatever the role.
Measurements move once a second.

Addresses here are absolute, as SunSpec writes them. Clients that count
registers from one - Hermod's own Modbus client among them - need the usual
offset of 1.


## Roles

Every client certificate carries exactly one role in the extension
`1.3.6.1.4.1.50316.802.1`, as an ASN.1 `UTF8String` - the Modbus.org PEN, per
[MBTLS] §8.4 and SunSpecTCP-29..31. The meter reads it during the handshake and
decides each request against it:

| Role | read | write commanded | write protected |
|------|:----:|:---------------:|:---------------:|
| `ReadOnlySunSpec`             | yes | no  | no  |
| `GridServiceSunSpec`          | yes | yes | no  |
| `NetworkAdministratorSunSpec` | yes | yes | yes |
| `SuperAdministratorSunSpec`   | yes | yes | yes |

A certificate without a role gets Modbus exception 01 for everything, as
SunSpecTCP-32 requires.

The decision is taken in the TLS frontend, once per request, before a single
Modbus byte reaches the device behind it.


## Signing in

Beside the Modbus/TLS listener there is an HTTP server, on port 2351 by default,
where a person signs in to administer the meter. It is a node's: the accounts,
the sessions, the log, the name resolution and the clock are
[WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node)'s, as they are in
every OpenChargingCloud program with a web interface, and the meter adds its
registers, its certificates, its signed readings and its roles.

A role is a user group of the same name - `systemadmin`, `auditor`, `viewer`,
`support`, `guest` - and that is what separates who may change this meter from who may
only watch it. What a role may do is data, as on every node: operations on
resources, written `meter:edit` (see [The JSON API](#the-json-api)). What an
account may do is asked of its groups at every request rather than remembered
at sign-in, so that taking somebody out of a group takes effect on their next
click and not at their next sign-in.

At the first start there are no accounts, so one administrator is made and its
password reported once, through `GeneratedUserId` and `GeneratedPassword`, for
the host to print. That account is `root`, in the group `systemadmin`. Accounts
live under `DataPath`, in `UsersAPI/users.db`.

Three things are served, and each answers for itself because Hermod dispatches
to the most specific of them first:

| | |
|---|---|
| `/` | the web interface |
| `/ext` | signing in, users, groups - the node's `HTTPExtAPI` |
| `/api/v1` | this meter's own JSON API |

Signing in is a `POST` to `/ext/login`, form-urlencoded with `login` and
`password` - where the web interface signs in, as every node's does - or to
`/ext/auth/login` with `{"login": ..., "password": ...}`. Either answers with
the session cookie that every resource below is read with.


### From before the groups

A meter from before it was a node kept its accounts in `UsersAPI/HTTPExtAPI.db`
and said what somebody may do with a role in its organization `EnergyMeter`.
Started on the same `DataPath`, it renames the file to `users.db` before
anything opens it, and puts every account that is in none of its groups into
the group of the strongest role that account held there - `IsAdmin` into
`systemadmin`, `IsAdminReadOnly` into `auditor`, `IsMember` into `viewer`,
`IsGuest` into `guest` - once, before anybody can sign in. An account that is in
one of the groups already is left as it is: somebody put it there. The roles in
the organization stay where they are, and grant nothing any more.


### More than one of them

The first administrator is not meant to be the only account. Under
Configuration -> Accounts an administrator makes more, gives each a role, resets
a password somebody has lost, and takes an account away again; everybody else
finds their own account there and nothing else.

Three of the four roles change nothing, which is the reason the page exists.
Watching what a meter is doing - on a night shift, over the phone, for an
audit - should not need the account that can also clear the energy counters or
replace the certificate. `viewer` sees the readings, the configuration, the
certificates and the log and touches none of them; `guest` sees only the
readings; `auditor` additionally may ask a time server whether it answers, which
sends traffic and is therefore not folded into reading.

No password is asked for when an account is made: the meter makes one, shows it
once, and keeps it nowhere it could be read back. The person it was made for
replaces it at `POST /ext/auth/password`, which asks for the current one
first - the one thing an administrator's reset cannot ask for, and the reason
the two are different routes.

Two rules, and only two:

* **The last administrator cannot be demoted or removed.** A meter with none
  left cannot be given another one from a browser, cannot be given a new
  certificate and cannot be told which CAs to accept; the only way back is a
  text editor on its disk. Stepping down is allowed as soon as somebody else is
  an administrator, which is what handing a meter over looks like.
* **A password is reset for somebody else, never for yourself.** That route asks
  for no current password, because an administrator does not know it - pointed
  at your own account it would be a way for whoever finds an unlocked browser to
  take it over.

A role that changes ends every session of that account, and so does a reset: a
browser holding the old answer of `/me` would go on offering buttons that now
answer 403, and a reset that left the old session alive would not have taken the
account back.


## The JSON API

The routes every node has are the node's: signing out and who is signed in, the
status and the clock, the configuration, name resolution and the time servers,
the certificate store, the log and its event stream, and a JSON 404 for any
other path below `/api`. They are WWCP_Node's `NodeHTTPAPI`, the same routes and
the same answers on every kind of node, and the meter's API adds what only a
meter has on top.

Everything below `/api/v1` needs the session cookie, and each resource names
the permission it wants: an operation - `read`, `edit` or `run` - on a resource,
written `meter:edit`, as on every node. The resources are the node's -
`configuration`, `dns`, `nts`, `certificates`, `ssh`, `log`, which a node asks
for only where its kind says so, and the meter does - and the meter's. A node
also knows `node`, `reset`, `reset-immediate`, `state`, `firmware` and
`signatures`: what every kind of node can be asked over OCPP by somebody who
signs for it. A meter speaks no OCPP, so nothing of it answers to these yet;
they are named here because a role may name them.

| Resource | read | edit | run |
|----------|------|------|-----|
| `meter` | the readings, the registers, the sessions, the meter in front of which it stands | the meter mode, clearing the energy counters, the meter in front of which it stands, registers written at the command line | starting and stopping a session, tariff-change readings, signing a fiscal reading |
| `configuration` | what the node is made of | | |
| `dns` | the name servers | changing them | looking a name up |
| `nts` | the time servers, and the clock | changing them | asking one: `sync`, `test` |
| `certificates` | the store and the keys that wait in it | a certificate, a CA | making a key and its request, bringing its certificate, taking a key that waits away |
| `ssh` | the SSH server: whether and where it runs, its host key, the sessions, every account's keys | switching it on or off, its port, passwords | |
| `keys` | the signing keys | making one, choosing the default, throwing one away | |
| `log` | the log, the log book, the event stream, their files over SFTP | | |
| `accounts` | who may sign in, and as what | making one, giving a role, resetting a password, taking one away | |

What a person may do follows from the groups their account is in:

| Role | may |
|------|-----|
| `viewer`      | read everything but the accounts and the SSH server |
| `auditor`     | what a viewer may, and `nts:run` |
| `guest`       | `meter:read` |
| `support`     | `meter:read`, `log:read`, and what a node's support may: `state:read`, `state:run`, `reset:run` |
| `systemadmin` | everything: every operation on every resource |

The viewer is the meter's own and narrower than a node's, which may read
everything: who may sign in to a meter is not something everybody who may look
at it has been told. For the same reason no role of the meter's reads `ssh` -
the SSH server's page lists every account's keys and who is connected - and the
page is the administrators'. Starting a session is `meter:run` rather than part of
`meter:edit`, because it is what a station operator does every day, and
clearing the energy counters is the one thing here that destroys something.
The support is the meter's own as well. A node's may see what is going on in
it and restart it once it is idle, which on a meter is nothing yet; the
meter's also reads the readings, the registers and the log - what somebody
called because a meter misbehaves has to see to say anything about it - and
neither how the meter is configured nor its certificates, keys or accounts.
At the command line that is `showMeterValues`, `readRegisters` and
`showConnections`.

Certificates and signing keys are each a resource of their own and not part of
changing network settings, because they are bigger things than any of those:
which certificate this meter shows is who it says it is, which CAs it trusts is
who may talk to it at all, and which key it signs with is what a bill can be
checked against. Somebody who may repoint a name server has not thereby been
handed the identity of the device.

The status needs a sign-in and nothing more, as on every node. An account in
several of these groups may do what any of them allows, and one in none of them
may do nothing else at all. A refusal names the roles that would have been
allowed - "This needs the viewer or auditor or systemadmin role." - so that it
also says whom to ask, and the log says what was refused and to whom, tagged
`auth`.

The roles are data, so the configuration file can add one or say differently
what one of the meter's may do, under `roles` - here for somebody who looks
after the time and nothing else:

```json
{ "roles": { "timekeeper": [ "meter:read", "nts:read", "nts:run" ] } }
```

A role from the file is listed with the others, can be given to an account like
them, and is held to exactly what the file says. Every start says in the log,
tagged `security`, what the file added or changed. A role that names a resource
this meter does not have stops the start - a typo would otherwise be a role
that quietly grants nothing - and so does one that tries to say what
`systemadmin` may do.

The names in the tables are what the API speaks. What a page shows is the
readable form - "Auditor" rather than `auditor`, and a role from the file by its
name - and it travels with the strongest role in `/api/v1/auth/me` rather than being
looked up, because every page that tells somebody what they may not do here
names their role in the same sentence and none of them should need a second
request to translate one word. The names of the roles in the organization from
before - `IsAdmin` to `IsGuest` - are still taken wherever a role is given, and
mean the group they were moved into.

| Resource | |
|----------|---|
| `POST /api/v1/auth/logout` | sign out: the session ends, and its cookie with it |
| `GET  /api/v1/auth/me` | who is signed in, their roles - the strongest as this meter spells it and as a person would say it - and their permissions, spelled out: `meter:read`, `nts:run`, ... |
| `GET  /api/v1/status` | the version, how long it has run, the sessions and the log - and the meter's serial and both listeners |
| `GET  /api/v1/meter` | the readings with scale factors applied, the mode, and what the simulated site is doing |
| `GET  /api/v1/meter/registers?start=&count=` | the raw register block |
| `GET  /api/v1/meter/connections` | who is connected over Modbus/TLS now, for whoever may read the log |
| `PUT  /api/v1/meter/mode` | `{"mode": 0\|1\|2}` or `{"mode": "net"\|"import"\|"export"}` |
| `POST /api/v1/meter/energy/reset` | clear both energy counters |
| `GET  /api/v1/configuration/upstream` | the meter in front of which it stands, how reaching it goes, the identities it can be shown |
| `PUT  /api/v1/configuration/upstream` | stand in front of another meter - see [In front of another meter](#in-front-of-another-meter) - or, with a blank host, in front of none |
| `GET  /api/v1/configuration` | what the node is made of: its web server, its accounts, its log and its time |
| `GET/PUT /api/v1/configuration/dns` | how it resolves names |
| `POST /api/v1/configuration/dns/query` | `{"name", "recordTypes", "server"}`: look one name up |
| `GET/PUT /api/v1/configuration/nts` | where it reads the time |
| `POST /api/v1/configuration/nts/sync` | check the clock now |
| `POST /api/v1/configuration/nts/test` | `{"host": "ptbtime2.ptb.de"}`: ask one time server everything, step by step |
| `GET  /api/v1/clock` | what time it is, and what that is worth - at the path every node has it at |
| `GET  /api/v1/configuration/certificates` | the certificate Modbus/TLS clients are shown now, the CA the meter was started with, and the SunSpec roles |
| `GET  /api/v1/certificates` | the certificate store: every certificate by kind, and what each listener shows now and next |
| `POST /api/v1/certificates` | put one in: `{"kind", "content" (base64), "password", "label", "usages"}` |
| `POST /api/v1/certificates/reload` | read the store's directory again |
| `GET/PATCH/DELETE /api/v1/certificates/{id}` | one certificate: rename it, switch it on or off, say what it is for, or take it out - refused while it is the only one a listener could show, or the last CA Modbus/TLS clients may be issued by |
| `POST /api/v1/certificates/requests` | make a key and its signing request: `{"subject", "usages", "reachableAs", "algorithm", "label"}`; the keys that wait are in `GET /api/v1/certificates`, under `requests` |
| `POST /api/v1/certificates/requests/answer` | `{"pem": ...}`, the signed certificate coming back, found its key by its public key |
| `DELETE /api/v1/certificates/requests/{id}` | take a key that waits away |
| `POST /api/v1/signedMeterValues` | one fiscal reading, signed: `{"format": "ocmf"\|"alfen", "key": "..."}` (needs `meter:run`; `GET` with query parameters is still accepted for existing callers) |
| `GET  /api/v1/sessions` | the charging session that is running, if one is, and the last stopped session until the next begins |
| `POST /api/v1/sessions/start` | begin one; answers with the time and the public key |
| `POST /api/v1/sessions/stop` | end it; answers with one OCMF document holding all its readings |
| `POST /api/v1/sessions/tariff-change` | a reading inside it where the tariff changes, now or at `at`; signed at the stop |
| `GET  /api/v1/keys` | the signing keys, without their private halves |
| `POST /api/v1/keys` | make one: `{"algorithm": "Ed448"}` (recorded in the metrological log book) |
| `PUT  /api/v1/keys/{id}/default` | sign with this one from now on (recorded in the metrological log book) |
| `DELETE /api/v1/keys/{id}` | throw one away, with everything it could still prove (recorded in the metrological log book; 404 when unknown) |
| `GET  /api/v1/accounts` | who may sign in, and the roles that can be given out |
| `POST /api/v1/accounts` | make one; leaving out the password gets one the meter made (recorded in the metrological log book) |
| `GET  /api/v1/accounts/roles` | what each role is called and what it grants |
| `PUT  /api/v1/accounts/{id}/role` | `{"role": "viewer"}` (recorded in the metrological log book) |
| `PUT  /api/v1/accounts/{id}/password` | a new password for somebody who lost theirs (recorded in the metrological log book) |
| `DELETE /api/v1/accounts/{id}` | take an account away (recorded in the metrological log book) |
| `GET  /api/v1/logs?limit=&after=&tag=` | what happened, newest last |
| `GET  /api/v1/logs/verify` | walk the log book on disk and check every line |
| `GET  /api/v1/events` | the log as a Server-Sent Events stream |

A `PUT` writes the configuration file before the change takes effect, and
answers with the section as it now stands. Unknown paths below `/api` answer
with a JSON 404 rather than falling through to the accounts.

```bash
curl -c jar -X POST http://127.0.0.1:2351/ext/auth/login -H 'Content-Type: application/json' -d '{"login":"root","password":"..."}'
```

```bash
curl -b jar http://127.0.0.1:2351/api/v1/meter
```

`GET /api/v1/meter` answers with the registers made readable, and beside them -
marked as belonging to no register - what the simulated site is doing:

```json
{ "total":      { "name": "total", "voltage_V": 229.5, "current_A": 19.69, "power_W": -4525 },
  "energy":     { "exported_Wh": 11, "imported_Wh": 18 },
  "meterMode":  { "value": 2, "name": "export",
                  "description": "in front of a generator: exporting only" },
  "simulation": { "load_W": 3225, "generation_W": 4525,
                  "timeOfDay": "2026-09-16T08:40:12+02:00", "dayLength_s": 600 } }
```

The load and the generation are what the mode selects *between*, so a page or a
client that has only the result cannot say why a meter in front of a generator
is reading zero at three in the morning.

State-changing requests are refused when a browser says they came from another
site, and 403 is used rather than 401 where signing in again would not help.


## The web interface

The same frame a charging station wears - a menu on the left, a page on the
right - so that somebody looking after both does not have to learn two
interfaces.

It lives in `ModbusTLSEnergyMeter/Frontend`: HTML, SCSS and TypeScript, bundled
by webpack into `Frontend/dist`, which the project file embeds into the assembly
as manifest resources. A meter is still one binary to deploy and still needs
nothing installed beside it; what changed is that the page has a toolchain
rather than being one file with everything inside it.

```bash
npm ci        # once
npm run build # or: npm run watch
npm run typecheck
```

`dotnet build` does this by itself when anything changed below `Frontend/src`,
or below `WWCP_Node/Frontend/src` - the WWCP_Node beside this repository in
`libs/`, which holds what the web interface of every kind of node shares and
is bundled in as `@node/...` - and `-p:SkipFrontendBuild=true` leaves it alone.

Pages: the meter and what it is measuring, the DNS client, the NTS client with
the state of the clock, the certificate store with the keys made here, the
signing keys, the charging sessions, the accounts,
the log as it happens, and the metrological log. On the DNS page name servers
can be added and removed and timeouts changed. The NTS page is the group of time
servers: each one is added, changed, switched off or deleted on its own, in a
dialog, and tested on its own in another, step by step; the rules the group is
held to, who stands behind legal time and the clock as it stands have a card
each; **Sync now** asks them all. Each save writes the configuration
file before the change takes effect, and sends only what its form shows - the
rest of the section stays as it was. Accounts is the one page everybody signed
in can reach, because everybody has a password of their own to change; what an
administrator additionally sees there is everybody else's account. What somebody
may not do is not offered: the controls are absent rather than
disabled-and-refused, though every request is checked again on arrival, so a
browser that puts them back gains nothing but a 403.

Every URL that is not one of the APIs and does not look like a file of the
bundle gets the stub with status 200, which is what makes a reload on a deep
link and a bookmark to one work. A URL that does look like a file and is not one
gets a real 404: a mistyped script tag must not hand the browser HTML to run.


## Certificates

One store for every certificate the meter shows and believes - the node's, as on
every OpenChargingCloud node - under `<DataPath>/certificates/`, with an
`index.json` beside the files and each certificate addressed by a short handle,
the first 16 hex digits of its SHA-256 fingerprint, rather than by a path. It
keeps four kinds:

| kind | what it is | below `certificates/` |
|---|---|---|
| `tlsServerIdentity` | what a listener of this meter shows, with its key | `tls/server-identity/` |
| `clientRoot` | a CA Modbus/TLS clients are issued by | `roots/clients/` |
| `tlsRoot` | a root a time or name server this meter asks may chain to | `roots/tls/` |
| `tlsServer` | a time or name server's own certificate, kept to be recognised | `tls/servers/` |

An identity is told which listener it is shown on, `modbus` or `web`, and what
each of them checks decides where its certificate comes from:

| | `modbus` | `web` |
|---|---|---|
| shown to | a charging station or a controller | a browser |
| issued by | a device PKI | wherever the operator's web certificates come from |
| checked against | the CA that peer has pinned | the browser's own trust store |
| at the first start | the certificate this meter was started with | one this meter signs for itself |

They are not the same certificate: one both would accept would have to be issued
by a CA that is both pinned by the charging station and trusted by the browser,
and nothing issues such a thing. An identity never told is shown on both. A TLS
root is told the same way which servers it vouches for, `dns` or `nts`, and a
client root is for Modbus/TLS alone. Any certificate may be marked with any
usage, one made up among them: an identity "for dns" is kept, and shown on no
listener, as it is for none of them.

Private keys are kept unencrypted, readable only by the account the meter runs
as where the platform says so, and the store says so in the log at every start.
A certificate copied into its directory by hand is taken in at the next start,
or at `POST /api/v1/certificates/reload`; every change of what the store holds
goes into the log book, tagged `security`. On the pages, what the meter believes
and recognises - the roots, with the SunSpec roles, and the servers - is under
Configuration -> Certificates, never with a private key; what its listeners
show, with the keys made for them on its "New key" tab, is under
Configuration -> Server identities.
The meter has no identity of its own as a client, and so no Identities page.

### From before

A meter whose certificates were in stores of its own - `certificates/modbus/`,
`certificates/web/` and `certificates/trust/` - finds them in the node's store
at its next start: each certificate with its key as an identity for the listener
it was for, keeping its note as its label; each key that asked for one and is
still waiting for it as a key that waits in the store, and one whose certificate
came as that identity, which holds it; and each accepted CA as a client root,
switched off where it was. What was moved is put below `certificates/moved/` rather than
deleted. What cannot be moved - a key of a kind this platform cannot hold with
its certificate, such as Ed448 - stays where it is and is named in the log at
every start.

A meter that kept what its listeners show as `tlsIdentity`, below
`tls/identity/` - as every node called an identity before it told who it is as
a client from who its servers are - keeps them as `tlsServerIdentity` from its
next start: each file moved to `tls/server-identity/`, with its name, its
switch and its listeners, and the log says how many.

### Asking for one

The private key is made in the meter and never leaves it. What goes out is a
PKCS#10 request; what comes back is a certificate, which is matched to the key
that asked for it by its public key before it becomes an identity - a
certificate this meter has no key for is no use to it, and finding that out at
the next handshake would be finding it out as an outage.

The keys are the node's certificate store's to make, as for every kind of node
that makes its own: the meter has it make them for `tlsServerIdentity`, what its
two listeners show, each told the listener it is for. On the page that is the
"New key" tab of Configuration -> Server identities; over the API:

```
POST /api/v1/certificates/requests
     {"subject": "CN=meter7.lan, O=Acme", "usages": ["web"], "reachableAs": ["meter7.lan"]}
                                             -> {"request": {"id", "csr", ...}, "store": ...}
POST /api/v1/certificates/requests/answer    {"pem": "-----BEGIN CERTIFICATE-----..."}
```

A key that waits stands among what the meter presents, with its request to copy.
The certificate that comes back - with the intermediates above it - needs no
id: it is matched by its public key, and becomes an identity of the listener
the key was made for, with the label it was made with. A certificate that comes
back later for the same key, a renewal, is put together with the key of the
identity that holds it. Making a key, bringing its certificate and taking a key
that waits away are `certificates:run`, which whoever may change the store has
as well.

### Signing requests from before

Until the store made keys the meter kept its own, one directory each below
`certificates/requests/` with `key.pem`, `request.pem` and `meta.json`. At the
next start each one still waiting for its certificate - or whose certificate
was taken out of the store since - waits in the store instead, as a TLS server
identity for the listener it was asked for, its note as its label and its names
as what it is reachable as; one whose certificate is in the store is that
identity, which holds its key. Either way its directory is put below
`certificates/moved/requests/`, with the request as it was sent. A key that
cannot be read, or is not the key of its request, is not taken over: it stays
where it is and is named in the log at every start.

### On which key

The kinds of key come from Hermod's `KeyAlgorithm`. ECDSA on the NIST curves,
`ecdsa-p256` when nobody says, and RSA are what every peer reads and what a TLS
stack can present; `ecdsa-p521` is secp521r1 - there is no secp521r2.

Hermod can make more - Edwards curves, ML-DSA, SLH-DSA - and a CA could sign
them. The store makes such a key all the same, and keeps a certificate that
comes back for it beside the key, shown to nobody, until a runtime can load the
two together: on this platform today none can.

**Whether a certificate can then be shown is still found out by doing it**, not
from a list: it depends on the operating system's TLS stack, on the runtime and
on the year. Hermod does one TLS handshake against itself, once per algorithm,
and a server key of a kind this machine cannot present is not made. An identity
put in for a listener is asked the same when it is first read: a P-521
certificate on Windows - SChannel has `NistP521` switched off - is passed over,
said once in the log, and the listener shows the next one it can.

The old spellings the meter's own store used before Hermod had a list - `ec256`,
`rsa3072`, `mldsa65` - are still read when a request from before is taken over,
so nothing is lost over a rename. Nothing writes them any more.

### Which one is shown

The node chooses, as it does for the listeners of every WWCP node
(`WWCPNode.ListenerCertificates`); the meter only names its two listeners. Of
the identities for a listener that are switched on and valid at this moment, the
one whose validity began last. Nothing else decides it, and nothing has to be
pressed:

* Both listeners ask **at every handshake**. A certificate that is valid now is
  shown to the next peer that connects - no restart, and existing connections
  are not disturbed. What was read from disk is kept for as long as it is in
  the store.
* A certificate put in today that becomes valid in two days is simply not the
  answer until then, and is the answer from the second it is. The page says
  which one is next and when it takes over.
* "Newest" is by `notBefore` and not by when it was put in, because what a
  certificate says about itself is the thing both ends of a handshake can check.
* An expired one stops being shown. The node looks every half minute, and at
  once when the store changes, so that a rollover is written into the log book
  when it happens ("Certificates: the listener 'modbus' shows ... from now on")
  rather than whenever the next peer turns up. Once a minute the meter says
  when what a listener shows runs out within three weeks with nothing to follow
  it.
* A listener may be given a **server key** of its own - Server identities, at
  `/api/v1/certificates/serverKeys` - for clients that pin a key rather than
  check a chain. Then what was issued for that key is shown, and where nothing
  is valid, the key's carrier, a certificate of its own dated 1970 to 9999. A
  next key is announced before it is switched to.
* One whose file cannot be read with its key is passed over for the next.

A certificate is kept with its key until it is taken out, so the one this meter
was running under last month can still be pointed at. The one being shown cannot
be taken out, switched off or given to the other listener while it is the only
one that could be: a listener with nothing to show refuses every handshake, and
doing that to oneself through a web page is not a mistake worth making possible.

### Who may connect

The client roots are the CAs a **Modbus/TLS client** certificate may be issued
by - more than one, on purpose. A meter in the field is reached by peers whose
certificates were issued by different people, and even with one issuer,
replacing it happens while both the old and the new one still have to work. A
single pinned CA makes that a flag day.

A client root is usually not a root at all but the issuing CA below one that
signs the clients and nothing else: the root above it signs the devices as well,
and would let any of them in. The Modbus/TLS listener judges a client against
the CA that issued it, so that is what is kept - and what the node's store takes
as a client root, as long as it is a CA.

Client roots are asked for at every handshake as well, so adding or switching
one off takes effect on the next connection. The last one that is switched on
cannot be taken out or switched off: a meter that accepts none refuses every
Modbus/TLS client.

This is only about Modbus/TLS. The web interface authenticates nobody by
certificate; there a person signs in with an account.

### The intermediates

A certificate signed by an issuing CA under a root is no use on its own: a peer
that holds only the root cannot build a path to it. So whatever came in the PEM
alongside the certificate - in the PEM that answers a request, or in the
PKCS#12 the meter was started with - is kept in the store with it and sent with
it - both listeners build an
`SslStreamCertificateContext` from the leaf and those intermediates, once per
distinct chain and with `offline: true`, so that building it never reaches for
the network. A server that pauses a handshake to fetch something is a server
somebody can hold still by not answering.

A root that turns up in the file is dropped rather than sent: bytes on the wire
that change nothing. So is the leaf, if it appears twice.

**This works on Linux and not on Windows**, and the difference is not in this
code. On Linux the intermediates go out as given - measured, not assumed: the
same certificate that arrives alone from a meter on Windows arrives with its
issuing CA from one on Linux, as `openssl s_client -showcerts` counts them.
Windows builds the chain it sends inside SChannel, from that machine's own
certificate stores, and ignores what a program hands it; the intermediates have
to be installed in the local computer's intermediate CA store instead. A meter
started on Windows with intermediates in its store says so in its log at
startup, rather than leaving it to be discovered as a handshake that fails for
no visible reason.


## Signed meter values

A reading over the JSON API is a number this meter says it measured. A signed
one is a number somebody can still check in a year, against a key that was this
meter's before the reading was taken.

The documents are written here and read by [ChargyCore.NET][chargy], which is
the same code that verifies real charging sessions under the German calibration
law. Everything below was established by producing a document and handing it to
that reader.

### The meter's own key

At the first start the meter makes itself a signing key and says so:

```
[notice signing] No signing key yet, so this meter made itself one:
                 '20260916-084817-ce51ba' (ECDSA-P256), fingerprint 06acf9619045e01e.
                 It is the identity of this meter and does not change.
```

It is kept under `<data>/keys`, apart from the TLS certificates and deliberately
so. A TLS key says "this listener is this host" for the length of a connection
and is replaced whenever a CA issues a new certificate; this one says "this
meter measured this", and has to go on meaning that for as long as anybody may
want to check a reading.

More keys can be made, because the formats disagree about cryptography and
cannot be talked out of it:

| Algorithm | |
|---|---|
| `ECDSA-P256` | OCMF's own algorithm, and what a meter makes for itself |
| `ECDSA-P384`, `ECDSA-P521`, `ECDSA-secp256k1` | the other curves OCMF names |
| `Ed25519`, `Ed448` | Edwards curves; the payload is signed directly |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | lattice signatures, for a document meant to outlive a quantum computer |
| `ECDSA-secp192r1` | only for Alfen, which parses no other curve |

The last one is 192 bits and nobody should choose it for anything new; it is
here because the Alfen format carries a 25 byte compressed point and refuses
everything else. It signs Alfen records and no OCMF documents: Chargy leaves an
OCMF document signed with secp192r1 unverified, so the meter answers such a
request with the algorithms that do sign OCMF.

A key can be made, made the identity, and removed - never the last one, because
a meter with no signing key can still measure and nothing it measures can be
shown to have come from it.

### A reading on its own

```bash
curl -b jar -X POST http://127.0.0.1:2351/api/v1/signedMeterValues -H 'Content-Type: application/json' -d '{"format":"ocmf"}'
```

```json
{ "format":     "OCMF",
  "timestamp":  "2026-09-16T08:48:17Z",
  "ocmf":       "OCMF|{\"FV\":\"1.0\", ...}|{\"SD\":\"3045...\",\"SA\":\"ECDSA-secp256r1-SHA256\",\"SE\":\"hex\"}",
  "publicKey":  { "publicKey": "3059...", "encoding": "hex", "format": "SubjectPublicKeyInfo" } }
```

`format` is `ocmf` or `alfen`, and `key` names a key other than the identity.
OCMF calls a reading that belongs to no charging session a fiscal reading and
counts it in a sequence of its own, which is the `"PG": "F12"` in the payload.

The public key comes with the answer in the shape that format's reader wants it,
which is not one shape: an OCMF reader hands an ECDSA key to a DER parser and
expects a SubjectPublicKeyInfo, and hands an Ed25519 or ML-DSA key straight to
the signature suite and expects the raw key. Getting that wrong produces a
document that is signed correctly and reads as a forgery.

### A charging session

```bash
curl -b jar -X POST http://127.0.0.1:2351/api/v1/sessions/start -H 'Content-Type: application/json' -d '{"identification":"DEADBEEF01","identificationType":"ISO14443"}'
```

```json
{ "timestamp":   "2026-09-16T08:48:18Z",
  "sessionId":   "20260916-084818-4e6b7b",
  "startValue":  0.0,
  "unit":        "kWh",
  "publicKey":   { "publicKey": "3059...", "encoding": "hex", "format": "SubjectPublicKeyInfo" },
  "ocmf":        "OCMF|{...\"PG\":\"T41\",...\"RD\":[{\"TX\":\"B\",\"RV\":0.0,...}]}|{...}" }
```

The public key is the point of answering at all: whoever gets it now can check
the document that comes back at the end against a key they were given before the
session began.

The start reading comes as a document of its own, signed when the session began:
the one reading `"B"`, with who charges, where and on which tariff, and a number
of its own in `PG`. The bare `startValue` beside it is a number saying a meter
stood somewhere at some moment, which is not evidence of anything; the signed
document is. It is for whoever has to rely on where the session began while it
still runs - a payment by the step, say, that offers the next step only once the
start is signed, and checks the session's document against it at the end. It is
not the session's document: that is still the one signed at the stop, below, with
the start reading in it again. A start reading that cannot be signed leaves
`ocmf` null and the session begun.

```bash
curl -b jar -X POST http://127.0.0.1:2351/api/v1/sessions/stop -H 'Content-Type: application/json' -d '{}'
```

```json
{ "timestamp":   "2026-09-16T08:48:27Z",
  "startValue":  0.0,
  "stopValue":   0.003,
  "energy_kWh":  0.003,
  "ocmf":        "OCMF|{...\"RD\":[{\"TX\":\"B\",\"RV\":0.0,...},{\"TX\":\"E\",\"RV\":0.003,...}]}|{...}" }
```

One document with both readings in it, and not two documents. That is what makes
it a charging session: two separately signed readings are two facts about a
meter, and the energy between them is an inference somebody else has to be
trusted to have drawn correctly. Here the subtraction is inside what was signed.

The start takes more than who charges, and all of it is optional:

| | OCMF | |
|---|---|---|
| `identificationType` | `IT` | how they were identified: `ISO14443` for a card, `EMAID` for a contract, `LOCAL` or `CENTRAL` for an account - one of the names OCMF has |
| `identification` | `ID` | whom they were identified as |
| `chargePointIdType` | `CT` | `EVSEID` or `CBIDC` |
| `chargePointId` | `CI` | the EVSE, or the charge box and its connector |
| `tariffText` | `TT` | the tariff - in the Bonn form `001;EUR;0;35;0;0`, or free text |
| `stationSessionId` | - | what whoever began the session calls it |

All but the last are signed. OCMF has no field for a session id, and one of this
meter's own inside what is signed would be read by no verifier there is; it comes
back beside the document instead, so that a station can tell its document from
another's. A stop may name it, `{"stationSessionId": "..."}`, and is then refused
if another session is running. A document with a tariff text says `"FV": "1.1"`,
the version that brought `TT`.

One session at a time, because this meter is one measuring point. Starting a
second while the first runs is a 409 naming the one that is open, and the key
the session started with is the key it is signed with at the end - a document
whose two readings were signed by different keys is not one document.

### Where the tariff changes

When the price of energy changes during a charge - at 22:00 by the clock, or
because the station was given a new tariff - the energy has to be cut there by
the meter, or whoever bills it has to guess. A reading at a change of the tariff
does that: one more reading inside the session, OCMF `TX` `"T"` between `"B"` and
`"E"`, signed at the stop as part of the session's one document.

```bash
curl -b jar -X POST http://127.0.0.1:2351/api/v1/sessions/tariff-change -H 'Content-Type: application/json' -d '{"tariffText":"001;EUR;0;25;0;0"}'
```

```json
{ "timestamp":      "2026-12-11T22:00:00.012Z",
  "sessionId":      "20261211-195503-8d1f2a",
  "value":          13.25,
  "unit":           "kWh",
  "timeSync":       "S",
  "tariffText":     "001;EUR;0;25;0;0",
  "tariffChanges":  1 }
```

Nothing is signed now and nothing is handed out as evidence: the value is in the
answer so that a station can report the very number the document will carry,
and the reading is kept with the session, on disk, until the stop signs it.

| | | |
|---|---|---|
| `tariffText` | the tariff from this reading on | appended to the session's `TT`, after a vertical bar: `001;EUR;0;35;0;0\|001;EUR;0;25;0;0` - the tariffs of all periods in order, as Chargy reads them. Without one the tariff stays, and the reading only cuts the session. A session begun without a tariff takes none later; a tariff text with a `\|` in it is refused |
| `stationSessionId` | the session meant | refused with a 409 when another is running |
| `at` | when | a moment still to come: the meter keeps it with the session and takes the reading by its own clock then, so the cut does not depend on how fast the command arrives - answered with a 202 and the moment. Past or absent: at once, answered with the reading |

One reading for later waits at a time; commanding another replaces it, one at
once leaves it waiting. It outlives a restart, and is taken late rather than not
at all when its moment passed while the meter was down - its time is when it was
taken. A stop takes it first when its moment has come, and drops it, with a
warning in the log, when it has not.

A session has room for 32 such readings, and fewer when its document would not
fit into the 8192 registers it is read from over Modbus: the key's signature
counts - an ML-DSA-87 signature takes more than half of them - and so do the
tariff texts. The reading that would not fit is refused, with a 422, while it can
still be; the readings are never below the last one, or the counter has gone
backwards and the reading is refused as a stop would be.


### Over Modbus: the session model

There is no standard for this. The German calibration law asks that the energy of
a charging session be signed by the meter that measured it, with who charged and
on which terms inside what was signed; SunSpec has models for what a meter
measures and none for whom. So the meter has a model of its own, in the range
SunSpec leaves to manufacturers, and a charging station finds it the way it finds
every SunSpec model - by walking the list from `SunS`. It is right behind the
device's own models, where their list used to end, and the end of the list is
behind it.

It is a wrapper and not a part of the simulation: a Modbus backend around another
one, which answers for the session model and hands every other request to the
device. The energy a session is signed with is read from the device's first meter
model the way a charging station reads it - integers with a scale factor for 201
to 204, a float for 211 to 214, Hermod's 24 registers for 213 - so the same
wrapper goes around any SunSpec meter.

Model 64900, its points counted from the register after its length:

| Point | Registers | | |
|---:|---:|---|---|
| 0 | 1 | command | **commanded** - `1` starts a session, `2` stops it, `3` takes a reading at a change of the tariff; reads 0 |
| 1 | 1 | state | `0` none, `1` running and the document of its start here, `2` stopped and its document here |
| 2 | 1 | error | why this connection's last command was refused, `0` when it was not |
| 3 | 1 | pad | |
| 4 | 64 | error text | the same in words |
| 68 | 32 | session id | **commanded** - for a start, what the session is to be known by; for a stop or a `3`, the session meant |
| 100 | 8 | `IT` | **commanded** |
| 108 | 40 | `ID` | **commanded** |
| 148 | 8 | `CT` | **commanded** |
| 156 | 40 | `CI` | **commanded** |
| 196 | 128 | `TT` | **commanded** - for a start the session's tariff, for a `3` the one from that reading on; more than one request writes it: at most 123 registers go into one |
| 324 | 32 | current session id | the session id the running session, or the stopped one whose document is here, is known by |
| 356 | 1 | public key length | in bytes |
| 357 | 2600 | public key | hex, as an OCMF reader wants it: a SubjectPublicKeyInfo for ECDSA, the raw key for EdDSA and ML-DSA |
| 2957 | 1 | document length | in bytes |
| 2958 | 8192 | document | while a session runs, the OCMF document of the reading it began at, signed on its own; once it was stopped, the session's one document |
| 11150 | 2 | at | **commanded** - when a `3` is to take its reading: UTC seconds since 1970, high word first; `0` for at once |
| 11152 | 2 | pending | when the reading commanded for later is due, in UTC seconds; `0` when none is |
| 11154 | 1 | tariff changes | how many readings at a change of the tariff the running session, or the stopped one whose document is here, has |
| 11155 | 1 | pad | |
| 11156 | 2 | last change time | when the last of them was taken, in UTC seconds; `0` when there is none |
| 11158 | 4 | last change value | what the meter stood at then, in mWh (kWh times a million), unsigned 64 bits, high word first |

Texts are UTF-8, two bytes to a register with the first in the high byte, padded
with NUL. The length is 11162; at this meter the model's id is at 40096. The
points from 11150 on came with the readings at a change of the tariff, after the
document, so that nothing before them moved.

**What a connection writes is that connection's.** The parameters of a command
are not shared registers: one connection does not see what another wrote, and
after each command they are empty again. An identification standing in a shared
register would otherwise be signed into the next session of whoever forgot to
write one.

A start is the parameters, then `1` into the command register - in one request
or several. A stop is `2`, with the session id first when the station wants to be
sure it stops its own. A reading at a change of the tariff is `3`, with the tariff
from there on in `TT`, the session id, and `at` when it is to be taken later -
as [over the JSON API](#where-the-tariff-changes). A station reads `last change
time` and `last change value` back afterwards to report the reading it caused. A
meter from before `3` answers it with exception `03`, as any number that is no
command. A refused command is answered with exception `03`, or
`04` when the counter could not be read or the session not signed, and the error
registers of that connection say why; the state and the document are everybody's.

The document of a stopped session is there, and on disk, until the next session
begins - a station that reads it a moment after the meter was restarted still
finds it. Reading it takes as many requests of 125 registers as its length needs.
While a session runs, the same registers hold the document of the reading it
began at, [signed on its own](#a-charging-session) - the state says which of the
two it is. A meter from before these showed no document while a session ran, and
a station that finds none then has been told nothing new.

The command and the parameters are commanded: a certificate with
`GridServiceSunSpec` - a charging station's - may begin and end a session, one
with `ReadOnlySunSpec` may read the document and nothing else. Either door, the
JSON API or Modbus, begins and ends the same session: one begun on the web page is
stopped by a station, and the other way round.

### Across a restart

A car left plugged in while the software is restarted is the ordinary case, not
the strange one, so a session that was running is still running when the meter
comes back:

```
[info   meter]    The energy counters came back where they were left: 5 imported, 0 exported (scale factor 0).
[notice sessions] The charging session '20260916-123213-dbc394' was running when this meter last
                  stopped and still is: started 2026-09-16 12:32:13Z at 0 kWh.
```

Two things have to survive for that to mean anything, and the second is the one
that is easy to miss. The session itself is kept in `<data>/sessions/session.json`
while it runs and taken away when it stops - a stopped session that came back
could be stopped a second time, into a second document for one charging session.

And the meter has to still be standing where it was. A real energy meter's
register is monotonic and survives losing power; most of what makes it a meter
rather than a sensor is that it does. This simulation held its counters in
memory, so every restart put them back to zero - invisible until something spans
a restart, and then a charging session that used a negative amount of energy. The
counters now live in `<data>/meter-state.json` and go back into the registers
before the first reading is taken.

Where that still fails, it says so rather than signing nonsense: if the counter
has gone backwards past where a session began - cleared, or lost further than the
last write - stopping it is refused and the session stays open until the counter
passes its start reading again.

### What the timestamp admits

Every OCMF reading carries one letter saying how far the clock behind it can be
trusted. This meter writes `S` only when a time server has actually answered,
and `I` otherwise. Claiming a synchronised clock it does not have would be lying
about the one field of a reading that cannot be checked afterwards - see
[Name resolution and the time](#name-resolution-and-the-time).


### Where they are on the page

Sessions sits beside the Meter rather than under Configuration: a charging
session is something this meter does, not something about how it is set up. It
shows whether one is running, starts and stops it, and signs a single reading on
demand. The signing keys sit under Configuration next to the certificates, which
is where somebody looking for "what this meter proves itself with" will look for
them even though they are not certificates.

Two things are handed over on that page and never again: the public key when a
session starts, and the document when it stops. Both come with a copy button,
because a document that is not written down when it is shown is gone - which is
the same rule the meter itself works by.

### Alfen

`format=alfen` writes the format of an Alfen charging station:

```
AP;0;3;APV7E5L6WT25QCJZSAMAPNF2PXMZ46UAJKZHJNXY;IKKLQAM6WIKM...====;J23QNXYVROMEN36...===;
```

Six fields, everything after the version base32 because the whole thing has to
survive being printed on a receipt and typed back in by hand. The data set is 82
bytes, little endian throughout, with no separators: the layout is the
specification.

**Checked by the reader, not by the writer.** A test here builds a record, and
then ChargyCore parses it back: every field comes back as it went in, the buffer
its verifier rebuilds is byte for byte the one that was signed, the signature
checks out over that buffer with ChargyCore's own curve and suite, and finally
`AlfenCrypt01.VerifyMeasurement` says `ValidSignature` about it. Five links, and
the last one is the one that counts: the four before it are this project
agreeing with itself.

That last link was missing for a while, and not because anything written here
failed it. `VerifyMeasurement` reaches from a reading to its measurement and
from there to the charging session, and ChargyCore's own constructors left both
of those null for anything they were handed - so it answered "Not an Alfen
measurement!", and one level up it rebuilt a buffer eight bytes different and
called a good record a forgery. Fixed there rather than worked around here.

What this is not, and the answer says so: an Alfen adapter. The format has
fields for one - an adapter identification, its firmware version and that
firmware's checksum - and this fills them from the meter's own serial number and
version, because leaving them empty would fail the signature they are part of.
A record from here is an Alfen-shaped record signed by this meter, which is what
makes it useful for exercising software that reads the format and what stops it
being an Alfen meter value.

[chargy]: https://github.com/OpenChargingCloud/ChargyCore.NET


## The log

Everything that happens inside this meter goes into one log: **every Modbus
request, allowed or refused**, every clock check, every change somebody made and
who made it, and whatever Hermod says while doing its part. The last 2000
entries are kept in memory, a host can mirror them to a console, and a browser
follows the same log over `/api/v1/events`.

A host that also reads commands on that console hands the log a way to write
around the line being typed, so that an entry arriving mid-word neither lands
inside the command nor waits for it:

```csharp
meter.ShareConsoleWith(cli.WriteBlock);   // line off, entry whole, line back
```

On disk it is two things, side by side in `<DataPath>/logs`:

* **The log files**, `meter-YYYY-MM-DD.log`: everything, one line per entry,
  for reading. One file per day, thirty days kept (`LogKeepDays`; `0` writes no
  files at all and keeps the log in memory only).
* **The log book**, `meter-YYYY-MM-DD.jsonl`: the entries that are evidence -
  every refused Modbus request and every write, every change of the meter
  mode, every certificate taken into use, every start and stop, every check of
  the clock and every change to where it reads the time, and what the time
  servers' certificates were judged to be - one line of JSON each, signed and
  chained. It is the node's metrological log, it is **kept whole**, and its
  newest lines are read back at the next start - numbering included, so that a
  browser following the log is not handed entries it has already seen.

One line per entry because that is the format that survives being read by
something other than this program: grep finds a line, jq takes it apart, and a
file truncated by a power cut loses its last line and nothing else.

The log book goes on where the signed log of a meter from before it was a node
left off: the same directory, the same file names, the same key, and a first
line pointing back at that log's last. Those older files hold everything that
meter wrote down, not only the evidence, and are kept whole with the rest.

The days are UTC days, as the timestamps in the files are. A file that cannot
be written is said once on stderr rather than once per entry, every entry
after that is tried again, and the first one that makes it is preceded by a
line saying how many are missing, since when and which numbers they had -
signed and chained like every other line, so that a check walks through it and
a log with a hole in it no longer calls itself whole. A line the disk took only
half of is taken back rather than left for the chain to trip over.

### And it is signed

Every line carries the hash of the line before it and a signature of its own:

```json
{ "id": 16, "timestamp": "...", "level": "warning", "tags": ["modbus","request","denied"],
  "message": "(none) 0x03 @40000+98 -> refused: no role extension in client cert",
  "data": { ... },
  "prev": "wJ8...=", "key": "d13924a2fd92f261",
  "hash": "1xx...=", "sig": "MEUCIQ...==" }
```

The key is ECDSA over P-256, made at the first start and kept in
`logs/signing-key.pem` (mode 600); the public half sits beside it as
`signing-key.pub.pem`. Its own key rather than the meter certificate: those
answer different questions, and a certificate that is reissued would leave the
old log needing the old certificate for ever.

`logs/` is below the data path, unless the meter is given a `LogPath` of its
own - the command line gives it the directory systemd made for the service's
logs, `/var/log/modbustlsenergymeter`, where the meter runs under systemd and
`--data` is not given. The log files, the log book and its key all go there.

Checking it is one question, asked deliberately: `GET /api/v1/logs/verify`, the
**Check the log** button on the Metrological log page, or `--verify-log` on the
command line. Three things are checked per line, and they catch different things - the
hash catches a line that was edited, the chain catches a line that was removed,
moved or inserted, and the signature catches a line written by something that
did not have this meter's key.

**What this is worth, and what it is not.** The key sits next to the log it
signs, so somebody who can write that directory can also read the key and sign a
log of their own invention. Signing catches a file that was edited, truncated in
the middle, reordered, or copied from another meter; it does not catch an
attacker who took the key. Cutting the *end* off a log is not caught either -
every remaining line is genuine and the file cannot know how long it was meant
to be. What catches both is the `head`, the hash of the newest line, reported by
all three of the routes above: write it down somewhere this meter cannot reach,
and a log that no longer leads to it has been rewritten no matter how well it
signs itself.

The log files are thinned out after `LogKeepDays` days by the date in their
names; the log book never is. A log book from before that was thinned out
begins with a line pointing at a day that was thrown away, and a check of the
whole of it says so.

```bash
jq -r 'select(.tags | index("denied")) | "\(.timestamp) \(.data.peer) \(.data.denyReason)"' data/logs/meter-*.jsonl
```

A request carries the whole of what was decided about it:

```json
{ "connectionId": 3, "peer": "127.0.0.1:50665", "role": null,
  "unitId": 1, "transactionId": 1, "functionCode": "0x03", "function": "ReadHoldingRegisters",
  "address": 40000, "quantity": 98,
  "allowed": false, "denyReason": "no role extension in client cert",
  "exceptionCode": "IllegalFunction", "responseBytes": 2, "duration_ms": 0.4 }
```

Refusals are warnings and carry the tag `denied`, so "show me everything that
was turned away" is one filter rather than a search through everything that was
not. A meter that recorded only what it permitted could not answer that question
afterwards at all.

Reading the log needs `log:read` and not merely `meter:read`: it holds the
addresses peers connect from and every certificate that was turned away, which
is more than somebody allowed to watch the readings was given. A node leaves its
log to anybody signed in; the meter's has more in it.


## The command line

`MeterCLI`, in `ModbusTLSEnergyMeter/CommandLine/`, is the meter's command
line: the commands every node has - `syncNTS`, `queryDNS`, `log`, `who` and the
rest - with the meter's serial number as the prompt. It is this library's and
not the program's, and the meter hands it to **whoever signs in over SSH by
itself**, so that a meter hosted by a test, a service or another program can be
told the same as one run by ModbusTLSEnergyMeterCLI. A host with a console of
its own runs one there:

```csharp
await new MeterCLI(meter).RunUntilStopped(meter.RunTask);
```

Beside the node's, the meter has commands of its own:

| Command | says or does | needs |
|---------|--------------|-------|
| `showMeterValues` | what the meter is measuring now: who it is, the three phases and their total, the frequency and both energy counters - what `GET /api/v1/meter` answers | `meter:read` |
| `showConnections` | who is connected over Modbus/TLS now: the connection by the number the log has it under, the SunSpec role in the certificate its client showed, from where, since when, how many requests it made and how many of them were refused, whose certificate it is and the TLS version | `log:read` |
| `readRegisters <address or name> [<count>]` | holding registers as a Modbus client reads them, up to 125 at once: each with its address, in hexadecimal, as a number, as a negative number where its highest bit is set, and as text where it is text | `meter:read` |
| `writeRegisters <address or name> <value> [<value> ...]` | holding registers as a Modbus client writes them, the values one behind the other from the address on | `meter:edit` |

```
meter-0001> readRegisters 40000 2
40000  0x5375  21365          "Su"
40001  0x6E53  28243          "nS"
meter-0001> writeRegisters 40094 1
Register 40094 written: 0x0001.
meter-0001> showConnections
#7  GridServiceSunSpec  from 192.168.1.20:51234, since 14:02:11, 312 requests (1 refused), the last at 14:07:23 - CN=station-7, O=Example, TLS 1.3
```

An address is written `40094` or `0x9C9E`, a value `1`, `0xFFFF` or `-1`. A
register of the meter's own simulation can be named instead, as SunSpec names
its points and in any case - `readRegisters TotWhImp`, `writeRegisters
MeterMode 1` - and **Tab** completes the name: `Mn`, `Md`, `Opt`, `Vr`, `SN`,
`DA`, `A`, `AphA` to `AphC`, `PhV`, `PhVphA` to `PhVphC`, `Hz`, `W`, `WphA` to
`WphC`, `TotWhExp`, `TotWhImp`, their scale factors (`A_SF`, `V_SF`, `Hz_SF`,
`W_SF`, `Wh_SF`), and the simulation's own `MeterMode` and `ResetEnergy`. A
name brings as many registers as its point has - sixteen of the serial number,
two of an energy counter - unless a count is typed. A meter that stands in
front of another takes addresses only: the names are the simulation's map, and
that meter's registers are where its own models put them. Both
register commands ask what every Modbus/TLS connection is handed - the
simulation or the meter in front of which this one stands, and the session
model behind its models - so that what is read is what a client would be
answered, and what a register does when it is written is the device's to say:
one that cannot be written is answered with the Modbus exception a client would
get, and nothing is written. What they do not ask is the policy of the
Modbus/TLS listener, which decides by the SunSpec role in a client's
certificate - nobody showed one here. What decides instead is what decides on
the web interface: an account over SSH needs the permission in the table, and
is refused in the sentence the web interface refuses it with; the console has
the process and may do everything. Every `writeRegisters` is in the log book,
with who wrote what and what the device answered.

A connection is listed from the moment its TLS handshake held until it is
closed, whether it has asked anything or not. The same list is
`GET /api/v1/meter/connections` - each connection with `id`, `peer`, `role`,
`clientSubject`, `clientFingerprint` (SHA-256), `protocol`, `since`,
`requests`, `refused` and `lastRequest` - and the **Connections** page of the
web interface, both for whoever may read the log.

A command is a class in that folder built from a `MeterCLI` - a new file and
nothing else, found without being listed - and tested in
`ModbusTLSEnergyMeterTests/MeterCLITests.cs`. A program with commands of its
own derives from `MeterCLI` and sets `CommandLines` anew after making the
meter.


## Name resolution and the time

Both are read from a configuration file, in the same two sections that a
LocalController uses, so one file can be written once and copied:

```json
{
  "dns": { "enabled": true, "servers": [ "192.168.1.1" ] },
  "nts": { "groups": {
    "legal": { "enabled": true,
               "servers": [ "ptbtime1.ptb.de", "ptbtime2.ptb.de",
                            "ptbtime3.ptb.de", "ptbtime4.ptb.de" ],
               "minServers": 2,
               "checkEverySeconds": 900,
               "legalTimeAuthority": "PTB" }
  } }
}
```

That `dns` block is one name server, asked over UDP on port 53. An entry of its
`servers` is an address or a host name, or an object saying more than that -
the form the DNS page writes the list back in:

```json
{ "address": "192.168.1.1", "port": 53, "transport": "UDP", "queryTimeoutSeconds": 2 }
```

A name server written as a URL - `udp://192.168.1.1:53` - is not a form the
file takes, and a meter given one does not start.

That `legal` group is what a meter asks when the file says nothing at all:
the PTB's four, of which two have to answer. Naming them changes nothing; it is
written out here because a file that names its time servers is a file somebody
can check. The section names its groups below `groups` - `legal`, the one the
meter's legal time and its log book rest on, and any others, as on every node
(see WWCP_Node's README). A section with keys outside of `groups` - the flat
section of the files from before there were groups - is refused at the start,
and says where they belong: move them into `nts.groups.legal`. No `nts`
section at all, and `"nts": { }`, is the legal group as above.

Every key of a group, and what it is when absent:

| Key | Default | |
|---|---|---|
| `enabled` | `true` | whether to ask at all |
| `servers` | the four above | a list, see below |
| `minServers` | `2`, or all of them when fewer | how many must answer for the group to have a time |
| `maxDeviationSeconds` | `60` | how far apart they may be before it is written down |
| `hostname` | - | one server instead of a list |
| `ntsKEPort`, `ntpPort` | `4460`, `123` | for that one server |
| `timeoutSeconds` | `10` | the single client's, and what a server's Test allows each step; the group asks with timeouts of its own |
| `checkEverySeconds` | `900` | how often the clock is checked |
| `legalTimeAuthority` | - | who the operator says stands behind it; `null` takes it away |
| `legalTimeToleranceSeconds` | `1` | how far off the clock may be |
| `legalTimeMaxAgeSeconds` | `3600` | how old the last check may be |

An entry of `servers` is a host name, or an object saying more than the name:

```json
{ "hostname": "time.local", "priority": 0, "ntsKEPort": 4460, "enabled": true }
```

A server can also be held to more than the usual checks of its TLS certificate:
to the SHA-256 fingerprint of the certificate it has to show, of the root its
chain has to end at, or both.

```json
{ "hostname":               "ptbtime1.ptb.de",
  "certificateFingerprint": "3F9A...64 hex digits...",
  "rootFingerprint":        "B676...64 hex digits...",
  "onMismatch":             "refuse" }
```

Either may be the pin of a key instead of a fingerprint: `spki:` and the
SHA-256 over the DER encoded SubjectPublicKeyInfo in hexadecimal - what a DANE
record `3 1 1` holds - or, as curl writes it, `sha256//` and base64. A
certificate renewed with the key it had keeps the pin of its key and loses its
fingerprint. Both kinds can stand side by side - `certificateFingerprints` and
`rootFingerprints` take a list - and the server is held to any one of them; the
meter in front of which this one stands is held the same way.

A fingerprint that does not match refuses the server - the key exchange does
not happen - unless `onMismatch` is `"record"`, which uses it all the same and
writes the mismatch into the log book. Either way the verdict is written there,
once per change of verdict rather than once per key exchange, and the NTS page
shows it beside the server with the fingerprints it is held to; the page's
dialog for a server edits them, and shows the fingerprints its last key exchange
saw for copying. A root the machine does not know can be put into
`<DataPath>/certificates/roots/tls` as a PEM or DER file; the meter reads it at
its next start, and from then on a server whose chain ends there is trusted.

Servers sharing a priority are **one band** and are asked together; a lower
priority is asked first. The four above share priority 0, because they are
peers - putting them in separate bands would say something about them that is
not true.

A group naming a single `hostname` and no list is a band of one, which is what
a file written before there were lists of servers says, and it keeps working.
A band of one is held to a quorum of one, and a group asking two of it is
refused. Saved over the API, such a group replaces the list - in the file as
well, so that the next start does not bring the list back.

A section that is absent is not a section set to nothing: it means the file has
no opinion, and what the constructor was handed stands. The same holds key by
key - a section mentioning nothing but `enabled` leaves the servers alone
rather than quietly reducing four to one, and one mentioning nothing but
`minServers` or `maxDeviationSeconds` holds the servers the meter already has
to it. A quorum those servers could never reach is refused: at the start,
before anything is asked, and over the API, before anything is written into
the file. A save over the API is laid over what is in effect - the page's
forms send what they show and nothing else - and the section it leaves in the
file is read the way the next start will read it before it is written.

The whole group is asked on that interval - authenticated, and without stepping
the meter's own clock - and what it reports is what the servers that answered
agree on, with a line for each of them. A reading is only worth what the
timestamp on it is worth, and a timestamp is worth more when four independent
servers agree about it than when one was available.

One server can also be asked on its own, which is what somebody does when the
group did not answer: the **Test** in its row of the NTS page,
`POST /api/v1/configuration/nts/test`, or `syncNTS <server>` at the command line
of ModbusTLSEnergyMeterCLI. Every step is written down with when it happened -
the name and its addresses, the TCP connection, the TLS handshake, the key
exchange with its algorithm, its cookies and the NTP servers it names, the
authenticated request and the offset it found - so that a server which fails is
seen failing at one of them. The TLS certificate is part of it: every
certificate of the chain this machine built, the root's as much as the
server's, with both ends of its validity and the days it has left, the root's
SHA-256 fingerprint, and whether the whole held up, with the reasons in words
where it did not. A server of the group is asked on its own ports; an address
among those the single client's key exchange named is asked with that
exchange's cookies, because an address cannot have a key exchange of its own.
The test asks with a client of its own and leaves what the group last did - and
the clock - as they were.

A host name written back into this file carries the root label
(`ptbtime1.ptb.de.`) because that is the absolute form it was parsed into, and
not a stray character. What the meter prints for somebody to read drops it
again.

"Legal time" is not a claim this meter can make on its own. It holds only while
a check against a time source **the operator has vouched for** is both recent
enough and close enough; without a named authority this is an ordinary clock
that happens to be checked, and `/api/v1/clock` says so in as many
words.


## What it does not do yet

* **A hard stop loses up to ten seconds of energy.** The counters are written
  down every ten seconds, at both ends of a charging session, and on an orderly
  stop; a process that is killed comes back where the last write left it. The
  loss is always downwards - a counter that came back slightly high would be a
  meter billing for energy nobody used.
* **A certificate this machine cannot present is kept and never shown.** Which
  ones those are is found out rather than assumed - see above - and .NET cannot
  hold an Ed448 or an ML-DSA private key at all, which is its own reason. Such
  an entry reads "not for a listener".
* **The pagination counters restart at zero if their file cannot be read.** OCMF
  numbers every document a meter signs so that a gap is visible; a meter that
  lost the file leaves exactly such a gap, which is the intended behaviour and
  worth knowing about.

* One meter per process. The unit identifier in the frame is not used to route,
  so several meters means several instances on several ports.
* The simulated day is the same day all year: sunrise at 6, sunset at 20, one
  bell curve in between. Enough for "does this controller do the right thing
  when the site exports", not enough for a seasonal study.
* An account is a person and the roles of the groups it is in, and that is the
  whole of it: there are no per-resource rights, so somebody who may write the
  meter mode may write all of it. Four roles are enough for a meter and would
  not be enough for much else.
* Nothing expires. An account stays until somebody takes it away, and there is
  no lockout after repeated wrong passwords beyond the rate limiting Hermod
  already does on signing in.
* A refused request is written down twice: once by the Modbus/TLS frontend in
  Hermod, which says `RBAC DENY ...` as it always did, and once by this meter as
  the audit record above. The second is the one with the data attached; the
  first is not ours to remove.
* Nothing carries the head of the log anywhere else by itself. Until something
  does - a syslog sink, a witness, a line in somebody's notes - the signing
  proves the files were not edited, and not that they are all the files there
  were. See the caveat above.


### Acknowledgements

This software is partly sponsored by the [NLnet Zero Commons Fund](https://nlnet.nl/commonsfund/) as part of the [EVQI](https://nlnet.nl/project/EVQI/) project and within this tested against the [Apache PLC4x](https://plc4x.apache.org) project.    
It is also part of the security extensions for the **Open Charge Point Protocol**.


## Your participation

This software is Open Source under the **Affero GPL 3.0 license**.
We appreciate your participation in this ongoing project, and your help to
improve it and the e-mobility ICT in general. If you find bugs, want to
request a feature or send us a pull request, feel free to use the normal
GitHub features to do so. For this please read the Contributor License
Agreement carefully and send us a signed copy or use a similar free and
open license.
