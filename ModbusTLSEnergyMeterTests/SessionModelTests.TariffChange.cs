/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of the Modbus/TLS Energy Meter <https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using cloud.charging.open.chargy;
using cloud.charging.open.chargy.Formats.OCMF;
using cloud.charging.open.EnergyMeters.ModbusTLS.Signing;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Tests
{

    /// <summary>
    /// Command 3 of the session model: a reading inside a charging session
    /// where its tariff changes, now or at a moment still to come, signed at
    /// the stop as one more reading of the session's one document.
    /// </summary>
    public partial class SessionModelTests
    {

        private const String  ANightTariff = "001;EUR;0;25;0;0";

        private static readonly DateTimeOffset  TenToTen = new (2026, 12, 11, 21, 50, 0, TimeSpan.Zero);


        #region AReadingAtAChangeOfTheTariff_IsSignedBetweenStartAndStop_WithTheTariffsOfBothPeriods()

        /// <summary>
        /// B, T, E in one document ChargyCore verifies, the tariff of each
        /// period in "TT" as Chargy reads them, and the reading read back from
        /// the model as the station reports it.
        /// </summary>
        [Test]
        public async Task AReadingAtAChangeOfTheTariff_IsSignedBetweenStartAndStop_WithTheTariffsOfBothPeriods()
        {

            var connection = await StationOn(await ModelBehind(new SunSpecBackendFactory(device!)));

            await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, ATariff);
            await connection.Give(SessionModel.SessionId,  SessionModel.SessionIdLength,  "station-session-1");
            Assert.That(await connection.Command(SessionCommand.Start), Is.Null, await connection.ErrorText());

            Assert.That(device!.RestoreEnergyCounters(13001, 0, 0), Is.True);

            await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, ANightTariff);
            await connection.Give(SessionModel.SessionId,  SessionModel.SessionIdLength,  "station-session-1");
            Assert.That(await connection.Command(SessionCommand.TariffChange), Is.Null, await connection.ErrorText());

            var taken = signer!.Sessions.Current!.TariffChanges.Single();

            await Assert.MultipleAsync(async () => {
                Assert.That(await connection.Error(),                                         Is.EqualTo(SessionRefusalKind.None));
                Assert.That(await connection.State(),                                         Is.EqualTo(SessionModelState.Running));
                Assert.That(await connection.Number(SessionModel.TariffChanges,   1),         Is.EqualTo(1));
                Assert.That(await connection.Number(SessionModel.LastChangeTime,  2),         Is.EqualTo((UInt64) taken.Timestamp.ToUnixTimeSeconds()));
                Assert.That(await connection.Number(SessionModel.LastChangeValue, 4),         Is.EqualTo(13_001_000UL), "13.001 kWh in mWh");
                Assert.That(await connection.Number(SessionModel.Pending,         2),         Is.Zero);
                Assert.That(await connection.Points(SessionModel.TariffText, 100),                Is.All.Zero, "nothing left over for the next command");
            });

            Assert.That(device!.RestoreEnergyCounters(15750, 0, 0), Is.True);
            Assert.That(await connection.Command(SessionCommand.Stop), Is.Null, await connection.ErrorText());

            var document = await connection.Document();
            var payload  = Payload(document);

            await Assert.MultipleAsync(async () => {

                Assert.That(Verify(document, await connection.PublicKey()),                    Is.EqualTo(VerificationResult.ValidSignature));
                Assert.That(payload["RD"]!.Select(reading => reading["TX"]?.Value<String>()),  Is.EqualTo(new[] { "B", "T", "E" }));
                Assert.That(payload["RD"]!.Select(reading => reading["RV"]!.Value<Decimal>()), Is.EqualTo(new[] { 12.5m, 13.001m, 15.75m }).Within(0.000001m));
                Assert.That(payload["TT"]?.Value<String>(),                                    Is.EqualTo($"{ATariff}|{ANightTariff}"));
                Assert.That(OCMFBonnTariff.ParseList(payload["TT"]!.Value<String>()!),         Has.Count.EqualTo(2), "Chargy reads the two periods");
                Assert.That(payload["PG"]?.Value<String>(),                                    Does.StartWith("T"), "the session's pagination, not one of its own");

                Assert.That(await connection.Number(SessionModel.TariffChanges,   1),          Is.EqualTo(1), "the stopped session's, beside its document");
                Assert.That(await connection.Number(SessionModel.LastChangeValue, 4),          Is.EqualTo(13_001_000UL));

            });

        }

        #endregion

        #region WithoutATariffText_TheTariffStays_AndTheSessionIsOnlyCut()

        [Test]
        public async Task WithoutATariffText_TheTariffStays_AndTheSessionIsOnlyCut()
        {

            Assert.That((await signer!.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);

            Assert.That(device!.RestoreEnergyCounters(13000, 0, 0), Is.True);
            Assert.That((await signer.ChangeTariff()).Value?.Reading?.Value, Is.EqualTo(13m));

            Assert.That(device.RestoreEnergyCounters(14000, 0, 0), Is.True);
            var stopped = (await signer.Stop()).Value!;

            var payload = Payload(stopped.Document);

            Assert.Multiple(() => {
                Assert.That(payload["TT"]?.Value<String>(),                                    Is.EqualTo(ATariff));
                Assert.That(payload["RD"]!.Select(reading => reading["TX"]?.Value<String>()),  Is.EqualTo(new[] { "B", "T", "E" }));
                Assert.That(stopped.TariffChangeReadings.Single().TariffText,                  Is.Null);
            });

        }

        #endregion

        #region WhatACommand3IsRefused_LeavesTheSessionAsItWas()

        /// <summary>
        /// No session, another session's id, a tariff that is not one tariff, a
        /// tariff for a session that began without one, and a counter that went
        /// backwards: each refused, as an exception and in the error registers,
        /// and the session as it was.
        /// </summary>
        [Test]
        public async Task WhatACommand3IsRefused_LeavesTheSessionAsItWas()
        {

            var connection = await StationOn(await ModelBehind(new SunSpecBackendFactory(device!)));

            Assert.That(await connection.Command(SessionCommand.TariffChange), Is.EqualTo(ModbusExceptionCode.IllegalDataValue));
            Assert.That(await connection.Error(),                              Is.EqualTo(SessionRefusalKind.NotRunning));

            await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, ATariff);
            await connection.Give(SessionModel.SessionId,  SessionModel.SessionIdLength,  "station-session-1");
            Assert.That(await connection.Command(SessionCommand.Start), Is.Null, await connection.ErrorText());

            async Task<SessionRefusalKind> Refused(String? SessionId, String? Tariff)
            {
                await connection.Give(SessionModel.SessionId,  SessionModel.SessionIdLength,  SessionId);
                await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, Tariff);
                Assert.That(await connection.Command(SessionCommand.TariffChange), Is.Not.Null, "refused");
                return await connection.Error();
            }

            Assert.That(await Refused("station-session-2", null),                       Is.EqualTo(SessionRefusalKind.NotThisSession));
            Assert.That(await Refused(null,                $"{ANightTariff}|{ATariff}"), Is.EqualTo(SessionRefusalKind.InvalidParameter));

            Assert.That(device!.RestoreEnergyCounters(12000, 0, 0), Is.True);
            Assert.That(await Refused(null, null),                                      Is.EqualTo(SessionRefusalKind.CounterBackwards));

            Assert.That(signer!.Sessions.Current!.TariffChanges, Is.Empty);

            Assert.That((await signer.Stop()).Refusal?.Kind, Is.EqualTo(SessionRefusalKind.CounterBackwards), "the counter is still below the start");
            Assert.That(device.RestoreEnergyCounters(13000, 0, 0), Is.True);
            Assert.That((await signer.Stop()).Value, Is.Not.Null);

            Assert.That((await signer.Start(SessionParameters.Nothing)).Refusal, Is.Null);
            Assert.That(await Refused(null, ANightTariff), Is.EqualTo(SessionRefusalKind.InvalidParameter), "no tariff before it to list it after");

            await connection.Give(SessionModel.SessionId, SessionModel.SessionIdLength, null);
            Assert.That(await connection.Command((SessionCommand) 4), Is.EqualTo(ModbusExceptionCode.IllegalDataValue));
            Assert.That(await connection.Error(),                      Is.EqualTo(SessionRefusalKind.UnknownCommand));
            Assert.That(await connection.ErrorText(),                  Does.Contain("3 takes a reading at a change of the tariff"));

        }

        #endregion

        #region ThirtyTwoReadings_AndNotOneMore()

        [Test]
        public async Task ThirtyTwoReadings_AndNotOneMore()
        {

            Assert.That((await signer!.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);

            for (var i = 1; i <= SessionSigner.MaxTariffChanges; i++)
            {
                Assert.That(device!.RestoreEnergyCounters((UInt32) (12500 + i), 0, 0), Is.True);
                Assert.That((await signer.ChangeTariff(TariffText: i % 2 == 0 ? ATariff : ANightTariff)).Refusal, Is.Null, $"reading {i}");
            }

            Assert.That((await signer.ChangeTariff()).Refusal?.Kind, Is.EqualTo(SessionRefusalKind.TooManyReadings));

            var stopped = (await signer.Stop()).Value!;

            Assert.Multiple(() => {
                Assert.That(Payload(stopped.Document)["RD"]!.Count(), Is.EqualTo(SessionSigner.MaxTariffChanges + 2));
                Assert.That(System.Text.Encoding.UTF8.GetByteCount(stopped.Document), Is.LessThanOrEqualTo(SessionModel.DocumentRegisters * 2));
                Assert.That(Verify(stopped.Document, MeterPublicKey.ForOCMF(keys!.Get(stopped.KeyId)!).Value), Is.EqualTo(VerificationResult.ValidSignature));
            });

        }

        #endregion

        #region AnMLDSASession_RunsOutOfRoomFirst_AndItsDocumentIsStillRead()

        /// <summary>
        /// An ML-DSA-87 signature takes more than half of the registers a
        /// document is read from. The readings that would make it too long are
        /// refused, and the document that is signed fits and is read whole.
        /// </summary>
        [Test]
        public async Task AnMLDSASession_RunsOutOfRoomFirst_AndItsDocumentIsStillRead()
        {

            var key         = keys!.Create("ML-DSA-87");
            var longTariff  = "001;EUR;0;35;0;0;" + new String('x', 200);
            var otherTariff = "001;EUR;0;25;0;0;" + new String('y', 200);

            Assert.That((await signer!.Start(new SessionParameters(TariffText: longTariff), key)).Refusal, Is.Null);

            var taken = 0;

            for (var i = 1; i <= SessionSigner.MaxTariffChanges; i++)
            {

                Assert.That(device!.RestoreEnergyCounters((UInt32) (12500 + i), 0, 0), Is.True);

                var answer = await signer.ChangeTariff(TariffText: i % 2 == 0 ? longTariff : otherTariff);

                if (answer.Refusal is SessionRefusal refusal)
                {
                    Assert.That(refusal.Kind, Is.EqualTo(SessionRefusalKind.TooManyReadings));
                    Assert.That(refusal.Why,  Does.Contain("ML-DSA-87"));
                    break;
                }

                taken++;

            }

            Assert.That(taken, Is.GreaterThan(0).And.LessThan(SessionSigner.MaxTariffChanges), "the room ran out before the count did");

            var connection = await StationOn(await ModelBehind(new SunSpecBackendFactory(device!)));

            Assert.That((await signer.Stop()).Value, Is.Not.Null);

            var document = await connection.Document();

            Assert.Multiple(() => {
                Assert.That(document,                           Is.Not.Empty, "read whole over Modbus");
                Assert.That(Payload(document)["RD"]!.Count(),   Is.EqualTo(taken + 2));
            });

        }

        #endregion

        #region TheSizeOfADocument_IsNeverUnderestimated(Algorithm)

        [TestCase("ECDSA-P256")]
        [TestCase("ECDSA-P384")]
        [TestCase("ECDSA-P521")]
        [TestCase("ECDSA-secp256k1")]
        [TestCase("Ed25519")]
        [TestCase("Ed448")]
        [TestCase("ML-DSA-44")]
        [TestCase("ML-DSA-65")]
        [TestCase("ML-DSA-87")]
        public void TheSizeOfADocument_IsNeverUnderestimated(String Algorithm)
        {

            var key      = keys!.Create(Algorithm);
            var payload  = signer!.Payload("T1", new SessionParameters(TariffText: ATariff));
            OCMFReadingToWrite[] readings = [
                signer.Reading(TenToTen,                         12.5m,  "B"),
                signer.Reading(TenToTen.AddMinutes(10),          13m,    "T"),
                signer.Reading(TenToTen.AddMinutes(20),          15.75m, "E")
            ];

            for (var i = 0; i < 20; i++)
            {
                var built = OCMFWriter.Build(keys, key, (JObject) payload.DeepClone(), readings);
                Assert.That(OCMFWriter.SizeOf(Algorithm, payload, readings), Is.GreaterThanOrEqualTo(System.Text.Encoding.UTF8.GetByteCount(built)));
            }

        }

        #endregion

        #region AReadingAtAMomentToCome_IsTakenByTheMetersClock()

        /// <summary>
        /// Commanded ahead, over Modbus with the "at" points: kept and shown
        /// while it waits, taken when the meter's clock gets there - with that
        /// moment as its time, however late the station would have been.
        /// </summary>
        [Test]
        public async Task AReadingAtAMomentToCome_IsTakenByTheMetersClock()
        {

            var clock = new ManualClock(TenToTen);
            var taken = new ConcurrentQueue<String>();

            signer!.Dispose();
            signer = SignerOn(new SunSpecBackendFactory(device!), Path.Combine(workingDirectory!, "sessions"), clock, OnTaken: taken.Enqueue);

            var connection = await StationOn(await ModelBehind(new SunSpecBackendFactory(device!)));

            await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, ATariff);
            Assert.That(await connection.Command(SessionCommand.Start), Is.Null, await connection.ErrorText());

            var tenOClock = TenToTen.AddMinutes(10);

            await connection.Give(SessionModel.TariffText, SessionModel.TariffTextLength, ANightTariff);
            Assert.That(await connection.GiveAt(tenOClock), Is.Null);
            Assert.That(await connection.Command(SessionCommand.TariffChange), Is.Null, await connection.ErrorText());

            await Assert.MultipleAsync(async () => {
                Assert.That(await connection.Number(SessionModel.Pending,       2), Is.EqualTo((UInt64) tenOClock.ToUnixTimeSeconds()));
                Assert.That(await connection.Number(SessionModel.TariffChanges, 1), Is.Zero, "not taken yet");
                Assert.That(await connection.Number(SessionModel.At,            2), Is.Zero, "nothing left over for the next command");
                Assert.That(File.ReadAllText(Path.Combine(workingDirectory!, "sessions", "session.json")), Does.Contain("\"pending\""), "on disk");
            });

            Assert.That(device!.RestoreEnergyCounters(13250, 0, 0), Is.True);

            clock.Advance(TimeSpan.FromMinutes(9));
            Assert.That(signer.Sessions.Current!.TariffChanges, Is.Empty, "a minute early");

            clock.Advance(TimeSpan.FromMinutes(1));

            // The reading is in the session a moment before the log says so,
            // on the timer's thread: wait for both.
            await Eventually(() => signer.Sessions.Current!.TariffChanges.Count == 1 && !taken.IsEmpty);

            var reading = signer.Sessions.Current!.TariffChanges.Single();

            await Assert.MultipleAsync(async () => {
                Assert.That(reading.Timestamp,                                      Is.EqualTo(tenOClock));
                Assert.That(reading.Value,                                          Is.EqualTo(13.25m));
                Assert.That(reading.TariffText,                                     Is.EqualTo(ANightTariff));
                Assert.That(await connection.Number(SessionModel.Pending,       2), Is.Zero);
                Assert.That(await connection.Number(SessionModel.LastChangeTime, 2), Is.EqualTo((UInt64) tenOClock.ToUnixTimeSeconds()));
                Assert.That(taken,                                                  Has.Some.Match(@"13[.,]25 kWh"));
            });

            Assert.That(device.RestoreEnergyCounters(14000, 0, 0), Is.True);
            Assert.That(await connection.Command(SessionCommand.Stop), Is.Null, await connection.ErrorText());

            var payload = Payload(await connection.Document());

            Assert.Multiple(() => {
                Assert.That(payload["RD"]!.Select(r => r["TX"]?.Value<String>()), Is.EqualTo(new[] { "B", "T", "E" }));
                Assert.That(payload["RD"]![1]!["TM"]?.Value<String>(),            Does.StartWith("2026-12-11T22:00:00,000"));
                Assert.That(payload["TT"]?.Value<String>(),                        Is.EqualTo($"{ATariff}|{ANightTariff}"));
            });

        }

        #endregion

        #region AReadingCommandedForLater_OutlivesARestart_AndIsTakenLateRatherThanNot()

        [Test]
        public async Task AReadingCommandedForLater_OutlivesARestart_AndIsTakenLateRatherThanNot()
        {

            var clock = new ManualClock(TenToTen);
            var path  = Path.Combine(workingDirectory!, "sessions");

            signer!.Dispose();
            signer = SignerOn(new SunSpecBackendFactory(device!), path, clock);

            Assert.That((await signer.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);
            Assert.That((await signer.ChangeTariff(TariffText: ANightTariff, At: TenToTen.AddMinutes(10))).Value?.Pending, Is.Not.Null);

            // The meter goes down, and comes back after the moment.
            signer.Dispose();
            clock.Set(TenToTen.AddMinutes(15));
            Assert.That(device!.RestoreEnergyCounters(13500, 0, 0), Is.True);

            var taken = new ConcurrentQueue<String>();
            signer = SignerOn(new SunSpecBackendFactory(device!), path, clock, OnTaken: taken.Enqueue);

            // The reading is in the session a moment before the log says so,
            // on the timer's thread: wait for both.
            await Eventually(() => signer.Sessions.Current!.TariffChanges.Count == 1 && !taken.IsEmpty);

            var reading = signer.Sessions.Current!.TariffChanges.Single();

            Assert.Multiple(() => {
                Assert.That(reading.Timestamp,              Is.EqualTo(TenToTen.AddMinutes(15)), "when it was taken, not when it was due");
                Assert.That(reading.TariffText,             Is.EqualTo(ANightTariff));
                Assert.That(signer.Sessions.Current.Pending, Is.Null);
                Assert.That(taken,                          Has.Some.Contains("due at 2026-12-11 22:00:00Z"));
            });

            // And the readings themselves outlive a restart, too.
            signer.Dispose();
            Assert.That(new ChargingSessions(path, clock).Current!.TariffChanges.Single(), Is.EqualTo(reading));

        }

        #endregion

        #region AStop_TakesAReadingThatIsDue_AndDropsOneThatIsNot()

        [Test]
        public async Task AStop_TakesAReadingThatIsDue_AndDropsOneThatIsNot()
        {

            var clock  = new ManualClock(TenToTen);
            var missed = new List<String>();

            signer!.Dispose();
            signer = SignerOn(new SunSpecBackendFactory(device!), Path.Combine(workingDirectory!, "sessions"), clock, OnMissed: missed.Add);

            // Due, but its timer has not come round: the stop takes it first.
            Assert.That((await signer.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);
            Assert.That((await signer.ChangeTariff(TariffText: ANightTariff, At: TenToTen.AddMinutes(10))).Value?.Pending, Is.Not.Null);

            clock.Set(TenToTen.AddMinutes(11));
            Assert.That(device!.RestoreEnergyCounters(13000, 0, 0), Is.True);

            var first = (await signer.Stop()).Value!;

            Assert.Multiple(() => {
                Assert.That(Payload(first.Document)["RD"]!.Select(r => r["TX"]?.Value<String>()), Is.EqualTo(new[] { "B", "T", "E" }));
                Assert.That(Payload(first.Document)["TT"]?.Value<String>(),                      Is.EqualTo($"{ATariff}|{ANightTariff}"));
            });

            // Not due yet: the session ends without it, and the log says so.
            Assert.That((await signer.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);
            Assert.That((await signer.ChangeTariff(TariffText: ANightTariff, At: TenToTen.AddHours(1))).Value?.Pending, Is.Not.Null);

            var second = (await signer.Stop()).Value!;

            clock.Advance(TimeSpan.FromHours(2));

            Assert.Multiple(() => {
                Assert.That(Payload(second.Document)["RD"]!.Select(r => r["TX"]?.Value<String>()), Is.EqualTo(new[] { "B", "E" }));
                Assert.That(Payload(second.Document)["TT"]?.Value<String>(),                      Is.EqualTo(ATariff));
                Assert.That(missed,                                                               Has.Some.Contains("was stopped before"));
                Assert.That(signer.Sessions.Current,                                              Is.Null, "nothing taken after the stop");
            });

        }

        #endregion

        #region AReadingCommandedForLater_IsReplacedByTheNext_NotByOneAtOnce()

        [Test]
        public async Task AReadingCommandedForLater_IsReplacedByTheNext_NotByOneAtOnce()
        {

            var clock = new ManualClock(TenToTen);

            signer!.Dispose();
            signer = SignerOn(new SunSpecBackendFactory(device!), Path.Combine(workingDirectory!, "sessions"), clock);

            Assert.That((await signer.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);

            Assert.That((await signer.ChangeTariff(TariffText: ANightTariff, At: TenToTen.AddMinutes(10))).Value?.Pending, Is.Not.Null);
            Assert.That((await signer.ChangeTariff()).Value?.Reading,                                                      Is.Not.Null, "one at once");
            Assert.That(signer.Sessions.Current!.Pending?.At,                                                              Is.EqualTo(TenToTen.AddMinutes(10)), "still waiting");

            Assert.That((await signer.ChangeTariff(TariffText: ATariff, At: TenToTen.AddMinutes(20))).Value?.Pending,      Is.Not.Null);
            Assert.That(signer.Sessions.Current!.Pending,                                                                  Is.EqualTo(new PendingTariffChange(TenToTen.AddMinutes(20), ATariff)));

            clock.Advance(TimeSpan.FromMinutes(10));
            Assert.That(signer.Sessions.Current!.TariffChanges, Has.Count.EqualTo(1), "the replaced one is not taken");

            clock.Advance(TimeSpan.FromMinutes(10));
            await Eventually(() => signer.Sessions.Current!.TariffChanges.Count == 2);

            Assert.That(signer.Sessions.Current!.TariffChanges[1].TariffText, Is.EqualTo(ATariff));

        }

        #endregion


        #region AReadingMonthsAhead_IsWaitedFor_PastWhatOneTimerWaits()

        /// <summary>
        /// A timer waits some 49 days at most; a reading commanded further ahead
        /// is still taken, and not before its moment.
        /// </summary>
        [Test]
        public async Task AReadingMonthsAhead_IsWaitedFor_PastWhatOneTimerWaits()
        {

            var clock = new ManualClock(TenToTen);

            signer!.Dispose();
            signer = SignerOn(new SunSpecBackendFactory(device!), Path.Combine(workingDirectory!, "sessions"), clock);

            Assert.That((await signer.Start(new SessionParameters(TariffText: ATariff))).Refusal, Is.Null);
            Assert.That((await signer.ChangeTariff(At: TenToTen.AddDays(60))).Value?.Pending, Is.Not.Null);

            clock.Advance(TimeSpan.FromDays(1));
            await Task.Delay(200);
            Assert.That(signer.Sessions.Current!.TariffChanges, Is.Empty, "59 days early");

            clock.Advance(TimeSpan.FromDays(59));
            await Eventually(() => signer.Sessions.Current!.TariffChanges.Count == 1);

            Assert.That(signer.Sessions.Current!.TariffChanges[0].Timestamp, Is.EqualTo(TenToTen.AddDays(60)));

        }

        #endregion


        #region (private) Helpers

        /// <summary>
        /// Wait for what a timer does on its own, a while at most.
        /// </summary>
        private static async Task Eventually(Func<Boolean> Condition)
        {

            var until = DateTime.UtcNow.AddSeconds(10);

            while (!Condition())
            {
                Assert.That(DateTime.UtcNow, Is.LessThan(until), "it did not happen");
                await Task.Delay(20);
            }

        }

        /// <summary>
        /// A clock that moves only when it is told to, and fires the timers
        /// whose time it then passes.
        /// </summary>
        private sealed class ManualClock(DateTimeOffset Start) : TimeProvider
        {

            private readonly Lock               gate    = new();
            private readonly List<ManualTimer>  timers  = [];
            private          DateTimeOffset     now     = Start;

            public override DateTimeOffset GetUtcNow()
            {
                lock (gate)
                    return now;
            }

            /// <summary>
            /// Move the clock without firing anything - as a meter that was not
            /// running while the time passed.
            /// </summary>
            public void Set(DateTimeOffset To)
            {
                lock (gate)
                    now = To;
            }

            public void Advance(TimeSpan By)
            {

                List<ManualTimer> due;

                lock (gate)
                {
                    now += By;
                    due  = [ .. timers.Where(timer => timer.Due is DateTimeOffset at && at <= now) ];
                    foreach (var timer in due)
                        timer.Due = null;
                }

                foreach (var timer in due)
                    timer.Fire();

            }

            public override ITimer CreateTimer(TimerCallback  Callback,
                                               Object?        State,
                                               TimeSpan       DueTime,
                                               TimeSpan       Period)
            {

                var timer = new ManualTimer(this, Callback, State);

                timer.Change(DueTime, Period);

                lock (gate)
                    timers.Add(timer);

                return timer;

            }

            private sealed class ManualTimer(ManualClock     Clock,
                                             TimerCallback   Callback,
                                             Object?         State) : ITimer
            {

                public DateTimeOffset? Due { get; set; }

                public void Fire()
                    => ThreadPool.QueueUserWorkItem(_ => Callback(State));

                public Boolean Change(TimeSpan DueTime, TimeSpan Period)
                {

                    if (DueTime == Timeout.InfiniteTimeSpan)
                    {
                        lock (Clock.gate)
                            Due = null;
                        return true;
                    }

                    if (DueTime == TimeSpan.Zero)
                    {
                        lock (Clock.gate)
                            Due = null;
                        Fire();
                        return true;
                    }

                    lock (Clock.gate)
                        Due = Clock.now + DueTime;

                    return true;

                }

                public void Dispose()
                {
                    lock (Clock.gate)
                        Due = null;
                }

                public ValueTask DisposeAsync()
                {
                    Dispose();
                    return ValueTask.CompletedTask;
                }

            }

        }

        #endregion

    }

}
