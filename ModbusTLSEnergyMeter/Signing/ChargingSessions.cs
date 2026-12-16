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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Signing
{

    /// <summary>
    /// A reading a charging session took where its tariff changed, OCMF TX "T".
    /// </summary>
    /// <param name="Timestamp">When it was taken.</param>
    /// <param name="Value">What the meter stood at then, in kWh.</param>
    /// <param name="TimeSync">How far the clock could be trusted then, OCMF "S" or "I".</param>
    /// <param name="TariffText">The tariff in force from this reading on, or null when it stays the one before.</param>
    public sealed record TariffChangeReading(DateTimeOffset  Timestamp,
                                             Decimal         Value,
                                             String          TimeSync,
                                             String?         TariffText)
    {

        #region ToJSON() / TryParse(JSON)

        public JObject ToJSON()

            => new (
                   new JProperty("timestamp",   Timestamp.UtcDateTime.ToString("o")),
                   new JProperty("value",       Value),
                   new JProperty("unit",        "kWh"),
                   new JProperty("timeSync",    TimeSync),
                   new JProperty("tariffText",  TariffText)
               );

        internal static TariffChangeReading? TryParse(JToken? JSON)
        {

            if (JSON is not JObject json)
                return null;

            var value    = json["value"]?.Type is JTokenType.Integer or JTokenType.Float ? json["value"]!.Value<Decimal>() : (Decimal?) null;
            var timeSync = json["timeSync"]?.Type == JTokenType.String ? json["timeSync"]!.Value<String>() : null;

            if (value is null || timeSync is null || !MeterJSON.TryReadMoment(json["timestamp"], out var timestamp))
                return null;

            return new TariffChangeReading(
                       timestamp,
                       value.Value,
                       timeSync,
                       json["tariffText"]?.Type == JTokenType.String ? json["tariffText"]!.Value<String>() : null
                   );

        }

        #endregion

    }


    /// <summary>
    /// A reading at a change of the tariff that was commanded for a moment
    /// still to come.
    /// </summary>
    /// <param name="At">When it is due.</param>
    /// <param name="TariffText">The tariff in force from that reading on, or null when it stays the one before.</param>
    public sealed record PendingTariffChange(DateTimeOffset  At,
                                             String?         TariffText)
    {

        #region ToJSON() / TryParse(JSON)

        public JObject ToJSON()

            => new (
                   new JProperty("at",          At.UtcDateTime.ToString("o")),
                   new JProperty("tariffText",  TariffText)
               );

        internal static PendingTariffChange? TryParse(JToken? JSON)

            => JSON is JObject json && MeterJSON.TryReadMoment(json["at"], out var at)
                   ? new PendingTariffChange(
                         at,
                         json["tariffText"]?.Type == JTokenType.String ? json["tariffText"]!.Value<String>() : null
                     )
                   : null;

        #endregion

    }


    /// <summary>
    /// A charging session this meter is measuring, from the reading it started
    /// at to the reading it ended at.
    /// </summary>
    /// <param name="Id">What this session is called.</param>
    /// <param name="StartedAt">When it began.</param>
    /// <param name="StartValue">What the meter stood at then, in kWh.</param>
    /// <param name="KeyId">The key the whole session will be signed with.</param>
    /// <param name="Parameters">Who charges, where, on which terms, and what whoever began it calls it.</param>
    public class ChargingSession(String              Id,
                                 DateTimeOffset      StartedAt,
                                 Decimal             StartValue,
                                 String              KeyId,
                                 SessionParameters?  Parameters   = null)
    {

        #region Data

        // Replaced rather than changed, so that whoever reads it while a
        // reading is added sees the readings before or after, never half.
        private TariffChangeReading[]  tariffChanges  = [];

        #endregion

        #region Properties

        /// <summary>What this session is called.</summary>
        public String          Id                  { get; } = Id;

        /// <summary>When it began.</summary>
        public DateTimeOffset  StartedAt           { get; } = StartedAt;

        /// <summary>What the meter stood at then, in kWh.</summary>
        public Decimal         StartValue          { get; } = StartValue;

        /// <summary>
        /// The key the whole session is signed with.
        /// </summary>
        /// <remarks>
        /// Pinned when the session starts rather than looked up when it stops.
        /// A session whose start reading was signed by one key and whose stop
        /// reading was signed by another is not one document and cannot be made
        /// into one.
        /// </remarks>
        public String          KeyId               { get; } = KeyId;

        /// <summary>
        /// Who charges, where, on which terms, and what whoever began it calls
        /// it - everything but the last of them signed into its document.
        /// </summary>
        public SessionParameters  Parameters       { get; } = Parameters ?? SessionParameters.Nothing;

        /// <summary>Who started it, when anybody said.</summary>
        public String?         Identification
            => Parameters.Identification;

        /// <summary>How they were identified.</summary>
        public String?         IdentificationType
            => Parameters.IdentificationType;

        /// <summary>
        /// The readings taken where the tariff changed, in the order taken.
        /// </summary>
        public IReadOnlyList<TariffChangeReading>  TariffChanges
            => tariffChanges;

        /// <summary>
        /// The reading at a change of the tariff commanded for later, or null.
        /// </summary>
        public PendingTariffChange?  Pending       { get; internal set; }

        /// <summary>
        /// The reading it began at, signed on its own when it began: an OCMF
        /// document with the one reading "B", for whoever has to rely on where
        /// the session began while it still runs - a payment by the step, say.
        /// Null where it could not be signed.
        /// </summary>
        /// <remarks>
        /// Not the session's document, which is still the one signed at the
        /// stop: that holds this reading again, and every one after it, and is
        /// what the session is billed by.
        /// </remarks>
        public String?         BeginDocument       { get; internal set; }

        /// <summary>
        /// The last reading of the session so far: where it began, or the last
        /// reading at a change of the tariff.
        /// </summary>
        public Decimal         LastValue
            => tariffChanges is [ .., var last ] ? last.Value : StartValue;

        /// <summary>
        /// The tariff text of the whole session as OCMF "TT" says it: the tariff
        /// it began with, and each one a reading at a change of the tariff
        /// brought, in order and separated by a vertical bar - the form Chargy
        /// reads as the tariff periods of one session. Null when it began
        /// without one.
        /// </summary>
        public String?         TariffTextOfAllPeriods
            => Parameters.TariffText is String first
                   ? String.Join(TariffPeriodSeparator,
                                 new[] { first }.Concat(tariffChanges.Select(reading => reading.TariffText).OfType<String>()))
                   : null;

        /// <summary>
        /// What separates the tariff periods in OCMF "TT".
        /// </summary>
        public const Char      TariffPeriodSeparator = '|';

        #endregion

        #region (internal) Add(Reading)

        internal void Add(TariffChangeReading Reading)
            => tariffChanges = [ .. tariffChanges, Reading ];

        #endregion

        #region (internal) StoredJSON() / TryParse(JSON, out Session)

        /// <summary>
        /// The session as it is kept on disk while it runs.
        /// </summary>
        /// <remarks>
        /// Everything the session was begun with, because the document written
        /// at the end has to say how the person was identified, where and on
        /// which tariff, and a restart must not lose any of it.
        /// </remarks>
        internal JObject StoredJSON()

            => new (
                   new JProperty("id",                  Id),
                   new JProperty("startedAt",           StartedAt.UtcDateTime.ToString("o")),
                   new JProperty("startValue",          StartValue),
                   new JProperty("keyId",               KeyId),
                   TextOrNull("identification",      Parameters.Identification),
                   TextOrNull("identificationType",  Parameters.IdentificationType),
                   TextOrNull("chargePointIdType",   Parameters.ChargePointIdType),
                   TextOrNull("chargePointId",       Parameters.ChargePointId),
                   TextOrNull("tariffText",          Parameters.TariffText),
                   TextOrNull("stationSessionId",    Parameters.StationSessionId),
                   new JProperty("tariffChanges",    new JArray(tariffChanges.Select(reading => reading.ToJSON()))),
                   new JProperty("pending",          Pending?.ToJSON()),
                   TextOrNull("beginDocument",       BeginDocument)
               );

        /// <summary>
        /// A session read back from disk, or null when the file says nothing
        /// usable.
        /// </summary>
        internal static ChargingSession? TryParse(JObject JSON)
        {

            var id          = JSON["id"]?.        Value<String>();
            var keyId       = JSON["keyId"]?.     Value<String>();
            var startValue  = JSON["startValue"]?.Value<Decimal>();

            if (id is null || keyId is null || startValue is null)
                return null;

            if (!MeterJSON.TryReadMoment(JSON["startedAt"], out var startedAt))
                return null;

            var session = new ChargingSession(
                              id,
                              startedAt,
                              startValue.Value,
                              keyId,
                              new SessionParameters(
                                  Text(JSON, "identificationType"),
                                  Text(JSON, "identification"),
                                  Text(JSON, "chargePointIdType"),
                                  Text(JSON, "chargePointId"),
                                  Text(JSON, "tariffText"),
                                  Text(JSON, "stationSessionId")
                              )
                          );

            // A reading taken at a change of the tariff that cannot be read
            // back any more makes the session nothing anybody can sign as what
            // it was: the document would leave out a reading that was taken.
            if (JSON["tariffChanges"] is JArray readings)
                foreach (var entry in readings)
                {
                    if (TariffChangeReading.TryParse(entry) is not TariffChangeReading reading)
                        return null;
                    session.Add(reading);
                }

            session.Pending       = PendingTariffChange.TryParse(JSON["pending"]);
            session.BeginDocument = Text(JSON, "beginDocument");

            return session;

        }

        #endregion

        #region ToJSON()

        public JObject ToJSON()

            => new (
                   new JProperty("sessionId",   Id),
                   new JProperty("startedAt",   StartedAt.UtcDateTime.ToString("o")),
                   new JProperty("startValue",  StartValue),
                   new JProperty("unit",        "kWh"),
                   new JProperty("keyId",       KeyId),
                   TextOrNull("identification",      Parameters.Identification),
                   TextOrNull("identificationType",  Parameters.IdentificationType),
                   TextOrNull("chargePointIdType",   Parameters.ChargePointIdType),
                   TextOrNull("chargePointId",       Parameters.ChargePointId),
                   TextOrNull("tariffText",          Parameters.TariffText),
                   TextOrNull("stationSessionId",    Parameters.StationSessionId),
                   new JProperty("tariffChanges",    new JArray(tariffChanges.Select(reading => reading.ToJSON()))),
                   new JProperty("pending",          Pending?.ToJSON()),
                   TextOrNull("beginDocument",       BeginDocument)
               );

        #endregion

        #region (private static) TextOrNull(Name, Text) / Text(JSON, Name)

        private static JProperty TextOrNull(String   Name,
                                            String?  Text)

            => Text is not null
                   ? new JProperty(Name, Text)
                   : new JProperty(Name, JValue.CreateNull());

        private static String? Text(JObject  JSON,
                                    String   Name)

            => JSON[Name]?.Type == JTokenType.String
                   ? JSON[Name]!.Value<String>()
                   : null;

        #endregion

    }


    /// <summary>
    /// A charging session that was stopped, as the one document it ended in.
    /// </summary>
    /// <param name="SessionId">What this meter called it.</param>
    /// <param name="StationSessionId">What whoever began it called it.</param>
    /// <param name="StartedAt">When it began.</param>
    /// <param name="StoppedAt">When it ended.</param>
    /// <param name="StartValue">What the meter stood at when it began, in kWh.</param>
    /// <param name="StopValue">What the meter stood at when it ended, in kWh.</param>
    /// <param name="Document">The signed OCMF document.</param>
    /// <param name="KeyId">The key it was signed with.</param>
    /// <param name="PublicKey">That key as an OCMF reader wants it.</param>
    /// <param name="PublicKeyEncoding">How that is written.</param>
    /// <param name="TariffChanges">The readings taken where the tariff changed, in the order taken.</param>
    public sealed record SignedSession(String                               SessionId,
                                       String?                              StationSessionId,
                                       DateTimeOffset                       StartedAt,
                                       DateTimeOffset                       StoppedAt,
                                       Decimal                              StartValue,
                                       Decimal                              StopValue,
                                       String                               Document,
                                       String                               KeyId,
                                       String                               PublicKey,
                                       String                               PublicKeyEncoding,
                                       IReadOnlyList<TariffChangeReading>?  TariffChanges   = null)
    {

        /// <summary>
        /// The readings taken where the tariff changed; none for a session that
        /// had none.
        /// </summary>
        public IReadOnlyList<TariffChangeReading>  TariffChangeReadings
            => TariffChanges ?? [];

        #region ToJSON() / TryParse(JSON)

        public JObject ToJSON()

            => new (
                   new JProperty("sessionId",          SessionId),
                   new JProperty("stationSessionId",   StationSessionId),
                   new JProperty("startedAt",          StartedAt.UtcDateTime.ToString("o")),
                   new JProperty("stoppedAt",          StoppedAt.UtcDateTime.ToString("o")),
                   new JProperty("startValue",         StartValue),
                   new JProperty("stopValue",          StopValue),
                   new JProperty("energy_kWh",         StopValue - StartValue),
                   new JProperty("unit",               "kWh"),
                   new JProperty("ocmf",               Document),
                   new JProperty("keyId",              KeyId),
                   new JProperty("publicKey",          PublicKey),
                   new JProperty("encoding",           PublicKeyEncoding),
                   new JProperty("tariffChanges",      new JArray(TariffChangeReadings.Select(reading => reading.ToJSON())))
               );

        /// <summary>
        /// A stopped session read back from disk, or null when the file says
        /// nothing usable.
        /// </summary>
        internal static SignedSession? TryParse(JObject JSON)
        {

            var sessionId   = JSON["sessionId"]?. Value<String>();
            var document    = JSON["ocmf"]?.      Value<String>();
            var keyId       = JSON["keyId"]?.     Value<String>();
            var publicKey   = JSON["publicKey"]?. Value<String>();
            var encoding    = JSON["encoding"]?.  Value<String>();
            var startValue  = JSON["startValue"]?.Value<Decimal>();
            var stopValue   = JSON["stopValue"]?. Value<Decimal>();

            if (sessionId is null || document is null || keyId is null || publicKey is null || encoding is null ||
                startValue is null || stopValue is null)
                return null;

            if (!MeterJSON.TryReadMoment(JSON["startedAt"], out var startedAt) ||
                !MeterJSON.TryReadMoment(JSON["stoppedAt"], out var stoppedAt))
                return null;

            var tariffChanges = new List<TariffChangeReading>();

            if (JSON["tariffChanges"] is JArray readings)
                foreach (var entry in readings)
                    if (TariffChangeReading.TryParse(entry) is TariffChangeReading reading)
                        tariffChanges.Add(reading);

            return new SignedSession(
                       sessionId,
                       JSON["stationSessionId"]?.Type == JTokenType.String ? JSON["stationSessionId"]!.Value<String>() : null,
                       startedAt,
                       stoppedAt,
                       startValue.Value,
                       stopValue.Value,
                       document,
                       keyId,
                       publicKey,
                       encoding,
                       tariffChanges
                   );

        }

        #endregion

    }


    /// <summary>
    /// The charging sessions of this meter, and the counters OCMF documents are
    /// numbered with.
    /// </summary>
    /// <remarks>
    /// One session at a time, because this meter is one measuring point: a
    /// second session started while the first is running would have to share
    /// the same energy counter with it, and neither document would then mean
    /// what it says.
    ///
    /// The counters are on disk and not in memory. OCMF numbers every document
    /// a meter signs, and the point of the number is that a gap in it is
    /// visible - which it stops being the moment a restart sets the count back
    /// to one.
    /// </remarks>
    public class ChargingSessions
    {

        #region Data

        private readonly Lock             countersLock = new();
        private readonly String           countersPath;
        private readonly String           sessionPath;
        private readonly String           lastPath;
        private readonly Action<String>?  onWriteError;

        private UInt64           transactions;
        private UInt64           fiscals;

        #endregion

        #region Properties

        /// <summary>The directory the counters live in.</summary>
        public String            Path          { get; }

        /// <summary>Where this reads the time.</summary>
        public TimeProvider      TimeProvider  { get; }

        /// <summary>The session that is running, or null when none is.</summary>
        public ChargingSession?  Current       { get; private set; }

        /// <summary>
        /// The last session that was stopped, as the document it ended in - or
        /// null when none was, or a session has begun since.
        /// </summary>
        /// <remarks>
        /// Kept on disk, because a charging station that asks for it a moment
        /// after the meter was restarted is asking for something that was
        /// signed and must not have gone. It goes when the next session begins,
        /// which is when whoever stopped this one has had every chance to read
        /// it.
        /// </remarks>
        public SignedSession?    Last          { get; private set; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Open, or create, the session bookkeeping of a meter.
        /// </summary>
        /// <param name="Path">The directory it lives in.</param>
        /// <param name="TimeProvider">Where it reads the time.</param>
        /// <param name="OnWriteError">Told when writing a session or counter file fails.</param>
        public ChargingSessions(String           Path,
                                TimeProvider?    TimeProvider   = null,
                                Action<String>?  OnWriteError   = null)
        {

            this.Path          = System.IO.Path.GetFullPath(Path);
            this.TimeProvider  = TimeProvider ?? System.TimeProvider.System;
            this.onWriteError  = OnWriteError;
            this.countersPath  = System.IO.Path.Combine(this.Path, "counters.json");
            this.sessionPath   = System.IO.Path.Combine(this.Path, "session.json");
            this.lastPath      = System.IO.Path.Combine(this.Path, "last.json");

            Directory.CreateDirectory(this.Path);

            try
            {

                if (File.Exists(countersPath))
                {
                    var json      = MeterJSON.ReadFile(countersPath);
                    transactions  = json["transactions"]?.Value<UInt64>() ?? 0;
                    fiscals       = json["fiscals"]?.     Value<UInt64>() ?? 0;
                }

            }
            catch
            {
                // Unreadable counters start again from zero rather than stopping
                // the meter. The gap that leaves is exactly what a gap in an
                // OCMF pagination counter is for.
            }

            // A session that was running when this meter last stopped. It is
            // still running: nothing about a charging session ends because the
            // software measuring it was restarted, and a car left plugged in
            // over a restart is the ordinary case rather than the strange one.
            try
            {

                if (File.Exists(sessionPath))
                    Current = ChargingSession.TryParse(MeterJSON.ReadFile(sessionPath));

            }
            catch
            {
                // An unreadable session file leaves no session running, which is
                // the safe direction: nothing gets signed on a start reading
                // nobody can vouch for.
            }

            try
            {

                if (File.Exists(lastPath))
                    Last = SignedSession.TryParse(MeterJSON.ReadFile(lastPath));

            }
            catch
            {
                // An unreadable document is one nobody can be handed again. It
                // was signed, and whoever stopped the session was answered with
                // it at the time.
            }

        }

        #endregion


        #region NextTransaction() / NextFiscal()

        /// <summary>
        /// The number of the next charging session document, OCMF "T".
        /// </summary>
        public UInt64 NextTransaction()
        {
            lock (countersLock)
            {
                transactions++;
                WriteCounters();
                return transactions;
            }
        }

        /// <summary>
        /// The number of the next reading this meter took on its own, OCMF "F".
        /// </summary>
        /// <remarks>
        /// A separate sequence from the sessions, as OCMF prescribes: a gap in
        /// one is not a gap in the other.
        /// </remarks>
        public UInt64 NextFiscal()
        {
            lock (countersLock)
            {
                fiscals++;
                WriteCounters();
                return fiscals;
            }
        }

        #endregion

        #region TryStart(...) / TryStop(out Session, out Error)

        /// <summary>
        /// Begin a charging session at the given reading.
        /// </summary>
        public Boolean TryStart(Decimal                            StartValue,
                                String                             KeyId,
                                String?                            Identification,
                                String?                            IdentificationType,
                                [NotNullWhen(true)]  out ChargingSession?  Session,
                                [NotNullWhen(false)] out String?          Error)

            => TryStart(StartValue,
                        KeyId,
                        new SessionParameters(IdentificationType, Identification),
                        out Session,
                        out Error);


        /// <summary>
        /// Begin a charging session at the given reading, with who charges,
        /// where, on which terms, and what whoever began it calls it.
        /// </summary>
        public Boolean TryStart(Decimal                            StartValue,
                                String                             KeyId,
                                SessionParameters                  Parameters,
                                [NotNullWhen(true)]  out ChargingSession?  Session,
                                [NotNullWhen(false)] out String?          Error)
        {

            lock (countersLock)
            {

                if (Current is not null)
                {
                    Session = null;
                    Error   = $"A charging session is already running here since " +
                              $"{Current.StartedAt.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z ('{Current.Id}'). " +
                               "This meter is one measuring point, so it can only be in one session at a time - stop that one first.";
                    return false;
                }

                var now = TimeProvider.GetUtcNow();

                Current = new ChargingSession(
                              $"{now:yyyyMMdd-HHmmss}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant()}",
                              now,
                              StartValue,
                              KeyId,
                              Parameters
                          );

                WriteSession();

                // The document of the session before has been there for whoever
                // stopped it to read; a session beginning is the end of that.
                Last = null;
                WriteLast();

                Session = Current;
                Error   = null;
                return true;

            }

        }

        /// <summary>
        /// End the session that is running, and hand it over.
        /// </summary>
        public Boolean TryStop([NotNullWhen(true)]  out ChargingSession?  Session,
                               [NotNullWhen(false)] out String?           Error)
        {

            lock (countersLock)
            {

                if (Current is null)
                {
                    Session = null;
                    Error   = "No charging session is running here, so there is nothing to stop.";
                    return false;
                }

                Session  = Current;
                Current  = null;

                WriteSession();

                Error    = null;
                return true;

            }

        }

        #endregion

        #region TrySetBeginDocument(Session, Document)

        /// <summary>
        /// Keep the document of the reading the given session began at with it,
        /// on disk - where it is still the one running.
        /// </summary>
        public Boolean TrySetBeginDocument(ChargingSession  Session,
                                           String           Document)
        {

            lock (countersLock)
            {

                if (!ReferenceEquals(Current, Session))
                    return false;

                Current.BeginDocument = Document;

                WriteSession();

                return true;

            }

        }

        #endregion

        #region TryAddTariffChange(Reading, out Error) / TrySetPending(Pending, out Error)

        /// <summary>
        /// Keep a reading taken at a change of the tariff with the session that
        /// is running, on disk before anybody is told it was taken.
        /// </summary>
        public Boolean TryAddTariffChange(TariffChangeReading                    Reading,
                                          [NotNullWhen(false)] out String?       Error)
        {

            lock (countersLock)
            {

                if (Current is null)
                {
                    Error = "No charging session is running here, so there is no tariff to change.";
                    return false;
                }

                Current.Add(Reading);

                WriteSession();

                Error = null;
                return true;

            }

        }

        /// <summary>
        /// Keep, or take away, the reading at a change of the tariff commanded
        /// for later, with the session that is running.
        /// </summary>
        public Boolean TrySetPending(PendingTariffChange?                   Pending,
                                     [NotNullWhen(false)] out String?       Error)
        {

            lock (countersLock)
            {

                if (Current is null)
                {
                    Error = "No charging session is running here, so there is no tariff to change.";
                    return false;
                }

                Current.Pending = Pending;

                WriteSession();

                Error = null;
                return true;

            }

        }

        #endregion

        #region Keep(Signed)

        /// <summary>
        /// Keep the document a session was stopped into, until the next one
        /// begins.
        /// </summary>
        public void Keep(SignedSession Signed)
        {
            lock (countersLock)
            {
                Last = Signed;
                WriteLast();
            }
        }

        #endregion

        #region (private) WriteLast()

        /// <summary>
        /// Write down the document of the last session, or take the file away
        /// when there is none.
        /// </summary>
        private void WriteLast()
        {

            try
            {

                if (Last is null)
                {
                    if (File.Exists(lastPath))
                        File.Delete(lastPath);
                    return;
                }

                var temporary = lastPath + ".new";
                File.WriteAllText(temporary, Last.ToJSON().ToString());
                File.Move(temporary, lastPath, overwrite: true);

            }
            catch (Exception e)
            {
                // A document that could not be written down is one a restart
                // would lose. Whoever stopped the session has it already, or
                // can read it until the meter is restarted.
                onWriteError?.Invoke($"The document of the last charging session could not be written down: {e.Message}");
            }

        }

        #endregion

        #region (private) WriteSession()

        /// <summary>
        /// Write down the session that is running, or take the file away when
        /// none is.
        /// </summary>
        /// <remarks>
        /// Written beside and moved into place, so that a process dying
        /// mid-write leaves the previous file rather than half of a new one -
        /// half a session file is a session nobody can stop.
        /// </remarks>
        private void WriteSession()
        {

            try
            {

                if (Current is null)
                {
                    if (File.Exists(sessionPath))
                        File.Delete(sessionPath);
                    return;
                }

                var temporary = sessionPath + ".new";

                File.WriteAllText(temporary, Current.StoredJSON().ToString());
                File.Move(temporary, sessionPath, overwrite: true);

            }
            catch (Exception e)
            {
                // A session that could not be written down is one a restart
                // would lose. Worth nothing stopping for, and the meter goes on
                // measuring it either way.
                onWriteError?.Invoke($"The running charging session could not be written down: {e.Message}");
            }

        }

        #endregion

        #region (private) WriteCounters()

        private void WriteCounters()
        {

            try
            {
                var temporary = countersPath + ".new";

                File.WriteAllText(
                    temporary,
                    new JObject(
                        new JProperty("transactions",  transactions),
                        new JProperty("fiscals",       fiscals)
                    ).ToString()
                );

                File.Move(temporary, countersPath, overwrite: true);
            }
            catch (Exception e)
            {
                // A counter that could not be written is a counter that will
                // repeat itself after a restart. Worth nothing stopping for, and
                // visible in the documents when it happens.
                onWriteError?.Invoke($"The session pagination counters could not be written down: {e.Message}");
            }

        }

        #endregion

    }

}
