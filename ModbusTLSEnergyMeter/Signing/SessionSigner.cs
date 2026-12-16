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

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Signing
{

    /// <summary>
    /// Why a charging session was not begun or not ended.
    /// </summary>
    /// <param name="Kind">What kind of no it is.</param>
    /// <param name="Why">In words.</param>
    public sealed record SessionRefusal(SessionRefusalKind  Kind,
                                        String              Why);


    /// <summary>
    /// What a command came to: what it did, or why not.
    /// </summary>
    public sealed record SessionAnswer<T>(T?               Value,
                                          SessionRefusal?  Refusal)
        where T : class
    {

        public static SessionAnswer<T> Done(T Value)
            => new (Value, null);

        public static SessionAnswer<T> Refused(SessionRefusalKind  Kind,
                                               String              Why)
            => new (null, new SessionRefusal(Kind, Why));

    }


    /// <summary>
    /// A session that was begun, and the key it will be signed with.
    /// </summary>
    public sealed record StartedSession(ChargingSession  Session,
                                        MeterKey         Key);


    /// <summary>
    /// What a change of the tariff came to: the reading taken, or the one
    /// commanded for later.
    /// </summary>
    /// <param name="Session">The session it belongs to.</param>
    /// <param name="Reading">The reading taken, when it was taken at once.</param>
    /// <param name="Pending">The reading commanded for later, when it was.</param>
    public sealed record TariffChangeAnswer(ChargingSession       Session,
                                            TariffChangeReading?  Reading,
                                            PendingTariffChange?  Pending);


    /// <summary>
    /// What this meter says about itself in every OCMF document it signs: as
    /// the gateway that signs, and about the meter that measured - which are
    /// one device while it measures with its own simulation, and two once it
    /// stands in front of another meter.
    /// </summary>
    /// <param name="SerialNumber">The serial number of the gateway, OCMF "GS".</param>
    /// <param name="Version">The version of this software, OCMF "GV".</param>
    /// <param name="Model">What the meter that measured is called, OCMF "MM".</param>
    /// <param name="Vendor">Who made it, OCMF "MV".</param>
    /// <param name="MeterSerialNumber">Its serial number, OCMF "MS"; the gateway's where null.</param>
    /// <param name="MeterFirmware">Its firmware, OCMF "MF"; this software's version where null.</param>
    public sealed record MeterDescription(String   SerialNumber,
                                          String   Version,
                                          String   Model,
                                          String   Vendor             = "Vanaheimr",
                                          String?  MeterSerialNumber  = null,
                                          String?  MeterFirmware      = null);


    /// <summary>
    /// Begins and ends the charging sessions of this meter, whoever asks: a
    /// person on the JSON API, or a charging station on the session model.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One place for both doors, so that what a session is - the reading it
    /// began at, the key it is signed with, who charged, the document it ends
    /// in - does not depend on which door it came through. A session begun over
    /// Modbus can be ended on the web page and the other way round, and either
    /// way it ends in the same document.
    /// </para>
    /// <para>
    /// One command at a time. Two stops arriving together would otherwise both
    /// read the counter, and the second would find no session and say so after
    /// the first had already taken it.
    /// </para>
    /// </remarks>
    public sealed class SessionSigner : IDisposable
    {

        #region Data

        /// <summary>
        /// How many readings at a change of the tariff one session may have at
        /// most, whatever room its document has: a station that commands one a
        /// minute has lost track of its tariff rather than found a new one.
        /// </summary>
        public const Int32                                      MaxTariffChanges = 32;

        private readonly SemaphoreSlim                          gate = new (1, 1);
        private readonly Func<Task<Decimal>>                    importedWh;
        private readonly Func<MeterDescription>                 description;
        private readonly Func<Boolean>                          clockIsSynchronised;
        private readonly Action                                 saveCounters;
        private readonly Action<String>                         onTaken;
        private readonly Action<String>                         onMissed;

        private static readonly TimeSpan                        MaxTimerWait = TimeSpan.FromDays(1);

        private readonly Lock                                   timerLock = new();
        private          ITimer?                                pendingTimer;
        private          Boolean                                disposed;

        #endregion

        #region Properties

        /// <summary>The sessions, the counters, and the last document.</summary>
        public ChargingSessions  Sessions  { get; }

        /// <summary>The keys sessions are signed with.</summary>
        public MeterKeyStore     Keys      { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Begin and end the charging sessions of a meter.
        /// </summary>
        /// <param name="Sessions">The sessions, the counters, and the last document.</param>
        /// <param name="Keys">The keys sessions are signed with.</param>
        /// <param name="ImportedWh">What the imported energy counter stands at, in Wh - or an EnergyUnreadable saying why not.</param>
        /// <param name="Description">What the meter says about itself in a document.</param>
        /// <param name="ClockIsSynchronised">Whether a time server has answered.</param>
        /// <param name="SaveCounters">Write the energy counters down, at both ends of a session.</param>
        /// <param name="OnTaken">Said when a reading commanded for later was taken.</param>
        /// <param name="OnMissed">Said when a reading commanded for later could not be taken, and why.</param>
        public SessionSigner(ChargingSessions        Sessions,
                             MeterKeyStore           Keys,
                             Func<Task<Decimal>>     ImportedWh,
                             Func<MeterDescription>  Description,
                             Func<Boolean>           ClockIsSynchronised,
                             Action                  SaveCounters,
                             Action<String>?         OnTaken    = null,
                             Action<String>?         OnMissed   = null)
        {

            this.Sessions             = Sessions;
            this.Keys                 = Keys;
            this.importedWh           = ImportedWh;
            this.description          = Description;
            this.clockIsSynchronised  = ClockIsSynchronised;
            this.saveCounters         = SaveCounters;
            this.onTaken              = OnTaken  ?? (_ => { });
            this.onMissed             = OnMissed ?? (_ => { });

            // A reading commanded for later before this meter was restarted is
            // still due - at once, when its moment passed while nothing here
            // was running: late, and saying when it was taken, rather than not
            // at all.
            Arm();

        }

        #endregion


        #region ReadImportedWh()

        /// <summary>
        /// What the imported energy counter stands at, in Wh.
        /// </summary>
        /// <exception cref="EnergyUnreadable">With why.</exception>
        public Task<Decimal> ReadImportedWh()

            => importedWh();

        #endregion

        #region Start(Parameters, Key = null)

        /// <summary>
        /// Begin a charging session, to be signed with the given key or with
        /// this meter's identity.
        /// </summary>
        public async Task<SessionAnswer<StartedSession>> Start(SessionParameters  Parameters,
                                                               MeterKey?          Key   = null)
        {

            var parameters = Parameters.Trimmed();

            if (!parameters.IsValid(out var invalid))
                return SessionAnswer<StartedSession>.Refused(SessionRefusalKind.InvalidParameter, invalid);

            var key = Key ?? Keys.Get(null);

            if (key is null)
                return SessionAnswer<StartedSession>.Refused(SessionRefusalKind.NoKey, "This meter has no signing key at all.");

            if (OCMFWriter.AlgorithmFor(key.Algorithm) is null)
                return SessionAnswer<StartedSession>.Refused(SessionRefusalKind.NoKey,
                                                             $"OCMF has no name for '{key.Algorithm}', so a document cannot say what it was signed with. " +
                                                             $"Sign with one of: {String.Join(", ", OCMFWriter.SigningAlgorithms)}.");

            await gate.WaitAsync();

            try
            {

                Decimal wh;

                try
                {
                    wh = await importedWh();
                }
                catch (EnergyUnreadable e)
                {
                    return SessionAnswer<StartedSession>.Refused(SessionRefusalKind.Unreadable, e.Message);
                }

                if (!Sessions.TryStart(wh / 1000m, key.Id, parameters, out var session, out var problem))
                    return SessionAnswer<StartedSession>.Refused(SessionRefusalKind.AlreadyRunning, problem);

                // The session's start reading is now on disk; the counter it was
                // taken from goes down beside it, so that a crash in between
                // cannot leave a session starting at a reading this meter no
                // longer stands at.
                saveCounters();

                // The reading it began at, signed on its own now, for whoever
                // has to rely on it before the session's document is signed at
                // the stop. One that cannot be signed leaves the session as it
                // was before there were such documents: begun, and signed as a
                // whole at its stop.
                try
                {

                    Sessions.TrySetBeginDocument(
                        session,
                        OCMFWriter.Build(
                            Keys,
                            key,
                            Payload($"T{Sessions.NextTransaction()}", session.Parameters),
                            [ Reading(session.StartedAt, session.StartValue, "B") ]
                        )
                    );

                }
                catch (Exception e)
                {
                    onMissed($"The reading the charging session '{session.Id}' began at could not be signed on its own: {e.Message}");
                }

                return SessionAnswer<StartedSession>.Done(new StartedSession(session, key));

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region Stop(StationSessionId = null)

        /// <summary>
        /// End the charging session that is running, into one signed document -
        /// the one the given session id names, when one is given.
        /// </summary>
        /// <remarks>
        /// One document and not two, because that is what makes it a charging
        /// session: two separately signed readings are two facts about a meter,
        /// and the energy between them is an inference somebody else has to be
        /// trusted to have drawn correctly. Here the subtraction is inside what
        /// was signed.
        /// </remarks>
        public async Task<SessionAnswer<SignedSession>> Stop(String? StationSessionId = null)
        {

            await gate.WaitAsync();

            try
            {

                // A reading at a change of the tariff whose moment has come
                // belongs into this document before its end. Taken first - and
                // before the end reading, which must not stand below it - as
                // its timer would have taken it had the stop not come between.
                if (Sessions.Current is ChargingSession due &&
                    due.Pending is PendingTariffChange pending &&
                    pending.At <= Sessions.TimeProvider.GetUtcNow())
                {
                    await TakePendingLocked(due, pending);
                }

                Decimal wh;

                try
                {
                    wh = await importedWh();
                }
                catch (EnergyUnreadable e)
                {
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.Unreadable, e.Message);
                }

                var stopValue = wh / 1000m;

                // Looked at before the session is taken away, so that a refusal
                // leaves it running rather than losing it.
                if (Sessions.Current is not ChargingSession open)
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.NotRunning,
                                                                "No charging session is running here, so there is nothing to stop.");

                if (!String.IsNullOrWhiteSpace(StationSessionId) &&
                    open.Parameters.StationSessionId != StationSessionId.Trim())
                {
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.NotThisSession,
                                                                $"The session running here is '{open.Parameters.StationSessionId ?? "(none given)"}', " +
                                                                $"not '{StationSessionId.Trim()}'. It is still running.");
                }

                if (stopValue < open.LastValue)
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.CounterBackwards,
                                                                $"This session {(open.TariffChanges.Count > 0 ? "was last read" : "started")} at {open.LastValue} kWh and the meter now stands at " +
                                                                $"{stopValue} kWh, so stopping it would report less energy than none. " +
                                                                 "The counter has gone backwards - cleared, or lost further than the last time " +
                                                                 "it was written down. The session is still running and can be stopped once the " +
                                                                 "counter passes where it began.");

                // The key the session began with, not whatever is the identity
                // now: a document whose two readings were signed by different
                // keys is not one document. Checked before the session is taken
                // away, so that a missing key or a signing failure leaves it
                // running rather than losing it.
                var key = Keys.Get(open.KeyId);

                if (key is null)
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.NoKey,
                                                                $"The key '{open.KeyId}' this session was started with is gone, " +
                                                                 "so the session cannot be signed as one document.");

                var now = Sessions.TimeProvider.GetUtcNow();

                String document;

                try
                {

                    document = OCMFWriter.Build(
                                   Keys,
                                   key,
                                   Payload($"T{Sessions.NextTransaction()}", PeriodsOf(open)),
                                   ReadingsOf(open, now, stopValue)
                               );

                }
                catch (Exception e)
                {
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.SigningFailed,
                                                                $"That session could not be signed: {e.Message}");
                }

                if (!Sessions.TryStop(out var session, out var problem))
                    return SessionAnswer<SignedSession>.Refused(SessionRefusalKind.NotRunning, problem);

                // A reading still to come will not: the session it was for has
                // ended before its moment.
                Arm();

                if (session.Pending is PendingTariffChange dropped)
                    onMissed($"The reading at a change of the tariff due at {dropped.At.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z was not taken: " +
                             $"the charging session '{session.Id}' was stopped before.");

                saveCounters();

                var (publicKey, encoding) = MeterPublicKey.ForOCMF(key);

                var signed = new SignedSession(
                                 session.Id,
                                 session.Parameters.StationSessionId,
                                 session.StartedAt,
                                 now,
                                 session.StartValue,
                                 stopValue,
                                 document,
                                 key.Id,
                                 publicKey,
                                 encoding,
                                 [ .. session.TariffChanges ]
                             );

                Sessions.Keep(signed);

                return SessionAnswer<SignedSession>.Done(signed);

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region ChangeTariff(StationSessionId = null, TariffText = null, At = null)

        /// <summary>
        /// Take a reading inside the charging session that is running, where
        /// its tariff changes: at once, or at the given moment when that is
        /// still to come.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The reading is kept with the session and signed with it at the stop,
        /// as one more reading of its one document, OCMF TX "T" between "B" and
        /// "E". Nothing is signed or handed out now: a reading signed on its own
        /// is a fact about a meter, and the energy of a tariff period an
        /// inference somebody else draws; inside the session's document the
        /// periods are part of what was signed.
        /// </para>
        /// <para>
        /// A tariff text given is the tariff from that reading on, and the
        /// document's "TT" lists the tariffs of all periods in order, separated
        /// by a vertical bar. None given leaves the tariff as it was, and the
        /// reading only cuts the session where the price of energy changes by
        /// the tariff it already has.
        /// </para>
        /// <para>
        /// A moment still to come is kept with the session, on disk, and the
        /// reading is taken by this meter's own clock when it comes - so where
        /// the session is cut does not depend on how fast a station's command
        /// gets here. One such reading waits at a time; commanding another
        /// replaces it. A reading at once leaves it waiting.
        /// </para>
        /// </remarks>
        /// <param name="StationSessionId">The session meant, when whoever asks wants to be sure.</param>
        /// <param name="TariffText">The tariff in force from the reading on, or null to keep the one before.</param>
        /// <param name="At">When to take the reading; null, or a moment that has passed, for at once.</param>
        public async Task<SessionAnswer<TariffChangeAnswer>> ChangeTariff(String?          StationSessionId   = null,
                                                                          String?          TariffText         = null,
                                                                          DateTimeOffset?  At                 = null)
        {

            await gate.WaitAsync();

            try
            {

                if (Sessions.Current is not ChargingSession open)
                    return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.NotRunning,
                                                                     "No charging session is running here, so there is no tariff to change.");

                if (!String.IsNullOrWhiteSpace(StationSessionId) &&
                    open.Parameters.StationSessionId != StationSessionId.Trim())
                {
                    return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.NotThisSession,
                                                                     $"The session running here is '{open.Parameters.StationSessionId ?? "(none given)"}', " +
                                                                     $"not '{StationSessionId.Trim()}'. Its tariff is as it was.");
                }

                var tariffText = String.IsNullOrWhiteSpace(TariffText) ? null : TariffText.Trim();

                if (tariffText is not null)
                {

                    if (tariffText.Any(Char.IsControl))
                        return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.InvalidParameter,
                                                                         "The tariff text has a control character in it.");

                    if (tariffText.Contains(ChargingSession.TariffPeriodSeparator))
                        return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.InvalidParameter,
                                                                         $"The tariff text has a '{ChargingSession.TariffPeriodSeparator}' in it, which separates the tariffs " +
                                                                          "of a session's periods in its document: one tariff at a time.");

                    if (open.Parameters.TariffText is null)
                        return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.InvalidParameter,
                                                                         "This session began without a tariff text, so its document cannot say which tariff came before this one. " +
                                                                         "Command the change without a tariff text to cut the session here, or begin sessions with their tariff.");

                }

                var now = Sessions.TimeProvider.GetUtcNow();

                if (At is DateTimeOffset at && at > now)
                {

                    var pending = new PendingTariffChange(at, tariffText);

                    // Room for it now, while it can still be said no to: at its
                    // moment there is nobody to answer.
                    if (Room(open, new TariffChangeReading(at, open.LastValue, "S", tariffText)) is SessionRefusal noRoom)
                        return SessionAnswer<TariffChangeAnswer>.Refused(noRoom.Kind, noRoom.Why);

                    var replaced = open.Pending;

                    if (!Sessions.TrySetPending(pending, out var problem))
                        return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.NotRunning, problem);

                    Arm();

                    if (replaced is not null)
                        onMissed($"The reading at a change of the tariff due at {replaced.At.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z in the charging session '{open.Id}' " +
                                 $"was replaced by one due at {at.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z.");

                    return SessionAnswer<TariffChangeAnswer>.Done(new TariffChangeAnswer(open, null, pending));

                }

                return await TakeLocked(open, tariffText);

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region (private) TakeLocked(Session, TariffText)

        /// <summary>
        /// Take a reading at a change of the tariff now, with the gate held.
        /// </summary>
        private async Task<SessionAnswer<TariffChangeAnswer>> TakeLocked(ChargingSession  Session,
                                                                         String?          TariffText)
        {

            Decimal wh;

            try
            {
                wh = await importedWh();
            }
            catch (EnergyUnreadable e)
            {
                return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.Unreadable, e.Message);
            }

            var reading = new TariffChangeReading(
                              Sessions.TimeProvider.GetUtcNow(),
                              wh / 1000m,
                              clockIsSynchronised() ? "S" : "I",
                              TariffText
                          );

            if (reading.Value < Session.LastValue)
                return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.CounterBackwards,
                                                                 $"This session was last read at {Session.LastValue} kWh and the meter now stands at {reading.Value} kWh. " +
                                                                  "The counter has gone backwards, so no reading is taken here; the session is still running.");

            if (Room(Session, reading) is SessionRefusal noRoom)
                return SessionAnswer<TariffChangeAnswer>.Refused(noRoom.Kind, noRoom.Why);

            if (!Sessions.TryAddTariffChange(reading, out var problem))
                return SessionAnswer<TariffChangeAnswer>.Refused(SessionRefusalKind.NotRunning, problem);

            // As at both ends of a session: the counter goes down beside the
            // reading taken from it.
            saveCounters();

            return SessionAnswer<TariffChangeAnswer>.Done(new TariffChangeAnswer(Session, reading, null));

        }

        #endregion

        #region (private) TakePendingLocked(Session, Pending)

        /// <summary>
        /// Take the reading commanded for later, with the gate held, and say
        /// what came of it - there is nobody waiting for an answer.
        /// </summary>
        private async Task TakePendingLocked(ChargingSession      Session,
                                             PendingTariffChange  Pending)
        {

            Sessions.TrySetPending(null, out _);

            var answer = await TakeLocked(Session, Pending.TariffText);

            if (answer.Value?.Reading is TariffChangeReading reading)
                onTaken($"The charging session '{Session.Id}' was read at a change of the tariff due at {Pending.At.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z: " +
                        $"{reading.Value} kWh at {reading.Timestamp.UtcDateTime:yyyy-MM-dd HH:mm:ss.fff}Z" +
                        (reading.TariffText is String tariff ? $", the tariff from there on '{tariff}'." : "."));
            else
                onMissed($"The reading at a change of the tariff due at {Pending.At.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z in the charging session '{Session.Id}' " +
                         $"was not taken: {answer.Refusal?.Why}");

        }

        #endregion

        #region (private) Arm() / TakePending()

        /// <summary>
        /// Set the timer for the reading commanded for later, or take it away
        /// when there is none.
        /// </summary>
        private void Arm()
        {

            lock (timerLock)
            {

                pendingTimer?.Dispose();
                pendingTimer = null;

                if (disposed || Sessions.Current?.Pending is not PendingTariffChange pending)
                    return;

                var due = pending.At - Sessions.TimeProvider.GetUtcNow();

                // A timer waits some 49 days at most. One further away is set
                // for a day and set again when it fires early, as any timer
                // that fires early is.
                pendingTimer = Sessions.TimeProvider.CreateTimer(
                                   _ => _ = TakePending(),
                                   null,
                                   due <= TimeSpan.Zero ? TimeSpan.Zero
                                       : due > MaxTimerWait ? MaxTimerWait
                                       : due,
                                   Timeout.InfiniteTimeSpan
                               );

            }

        }

        /// <summary>
        /// Take the reading commanded for later, when its moment has come and
        /// it is still the one commanded.
        /// </summary>
        private async Task TakePending()
        {

            try
            {

                await gate.WaitAsync();

                try
                {

                    if (disposed)
                        return;

                    if (Sessions.Current is ChargingSession open &&
                        open.Pending  is PendingTariffChange pending)
                    {

                        // A timer fires a little early now and then; one that
                        // did is set again rather than taking a reading before
                        // the moment it was commanded for.
                        if (pending.At > Sessions.TimeProvider.GetUtcNow())
                        {
                            Arm();
                            return;
                        }

                        await TakePendingLocked(open, pending);

                    }

                    Arm();

                }
                finally
                {
                    gate.Release();
                }

            }
            catch (ObjectDisposedException)
            {
                // The meter went away under the timer.
            }
            catch (Exception e)
            {
                onMissed($"A reading at a change of the tariff could not be taken: {e.Message}");
            }

        }

        #endregion

        #region (private) Room(Session, Next)

        /// <summary>
        /// Why the session's document would have no room for one reading more,
        /// or null when it has.
        /// </summary>
        /// <remarks>
        /// Counted as the document will be at the stop: every reading so far,
        /// this one, and an end reading with more digits than any this session
        /// will see, signed with the key the session began with - an ML-DSA
        /// signature takes more than half of the room on its own.
        /// </remarks>
        private SessionRefusal? Room(ChargingSession      Session,
                                     TariffChangeReading  Next)
        {

            if (Session.TariffChanges.Count >= MaxTariffChanges)
                return new SessionRefusal(SessionRefusalKind.TooManyReadings,
                                          $"This session has {Session.TariffChanges.Count} readings at a change of the tariff already, " +
                                          $"and {MaxTariffChanges} is as many as one session takes.");

            if (Keys.Get(Session.KeyId) is not MeterKey key)
                return new SessionRefusal(SessionRefusalKind.NoKey,
                                          $"The key '{Session.KeyId}' this session was started with is gone, so it cannot be signed as one document.");

            var readings = Session.TariffChanges.Append(Next).ToArray();
            var tariff   = Session.Parameters.TariffText is String first
                               ? String.Join(ChargingSession.TariffPeriodSeparator,
                                             new[] { first }.Concat(readings.Select(reading => reading.TariffText).OfType<String>()))
                               : null;

            var size     = OCMFWriter.SizeOf(
                               key.Algorithm,
                               Payload($"T{UInt64.MaxValue}", Session.Parameters with { TariffText = tariff }),
                               [
                                   Reading(Session.StartedAt, Session.StartValue, "B"),
                                   .. readings.Select(reading => ReadingOf(reading)),
                                   Reading(Next.Timestamp, Next.Value + 1_000_000_000m, "E")
                               ]
                           );

            var room     = SessionModel.DocumentRegisters * 2;

            return size > room
                       ? new SessionRefusal(SessionRefusalKind.TooManyReadings,
                                            $"With one reading more this session's document would take up to {size} bytes, and a document is read " +
                                            $"over Modbus from {room}. It was begun with a {key.Algorithm} key, whose signatures are " +
                                            $"{OCMFWriter.MaxSignatureBytes(key.Algorithm)} bytes; the tariff texts of its periods count too.")
                       : null;

        }

        #endregion

        #region (private) PeriodsOf(Session) / ReadingsOf(Session, StoppedAt, StopValue) / ReadingOf(Reading)

        /// <summary>
        /// What the session was begun with, with the tariffs of all its periods.
        /// </summary>
        private static SessionParameters PeriodsOf(ChargingSession Session)

            => Session.Parameters with { TariffText = Session.TariffTextOfAllPeriods };

        /// <summary>
        /// The readings of the session's one document: where it began, where
        /// its tariff changed, and where it ended.
        /// </summary>
        private IEnumerable<OCMFReadingToWrite> ReadingsOf(ChargingSession  Session,
                                                           DateTimeOffset   StoppedAt,
                                                           Decimal          StopValue)
        {

            yield return Reading(Session.StartedAt, Session.StartValue, "B");

            foreach (var reading in Session.TariffChanges)
                yield return ReadingOf(reading);

            yield return Reading(StoppedAt, StopValue, "E");

        }

        /// <summary>
        /// A reading at a change of the tariff, with how far the clock could be
        /// trusted when it was taken rather than when it is signed.
        /// </summary>
        private static OCMFReadingToWrite ReadingOf(TariffChangeReading Reading)

            => new (
                   Reading.Timestamp,
                   Reading.Value,
                   "T",
                   TimeSync:  Reading.TimeSync
               );

        #endregion

        #region Dispose()

        /// <summary>
        /// Let go of the timer of a reading commanded for later. The reading
        /// stays with the session, on disk, for the next start of this meter.
        /// </summary>
        public void Dispose()
        {

            lock (timerLock)
            {
                disposed = true;
                pendingTimer?.Dispose();
                pendingTimer = null;
            }

        }

        #endregion


        #region Payload(Pagination, Parameters = null)

        /// <summary>
        /// Everything an OCMF document says about the meter it came from, and
        /// about the session when it is one.
        /// </summary>
        public JObject Payload(String              Pagination,
                               SessionParameters?  Parameters   = null)
        {

            var meter   = description();

            var payload = new JObject(

                              // "TT" came with 1.1; a document carrying one says
                              // it is of a version that has it.
                              new JProperty("FV",  Parameters?.TariffText is not null ? "1.1" : "1.0"),

                              // The gateway and the meter are the same device
                              // here, and saying so twice is what the format
                              // expects rather than a mistake.
                              new JProperty("GI",  "Vanaheimr ModbusTLSEnergyMeter"),
                              new JProperty("GS",  meter.SerialNumber),
                              new JProperty("GV",  meter.Version),

                              new JProperty("PG",  Pagination),

                              new JProperty("MV",  meter.Vendor),
                              new JProperty("MM",  meter.Model),
                              new JProperty("MS",  meter.MeterSerialNumber ?? meter.SerialNumber),
                              new JProperty("MF",  meter.MeterFirmware     ?? meter.Version)

                          );

            // Absent rather than false when nobody was identified: "IS": false
            // says the meter looked and found nobody, which is a different claim
            // from a reading that was never about a person.
            if (Parameters?.Identification is String identification)
            {
                payload.Add("IS",  true);
                payload.Add("IT",  Parameters.IdentificationType ?? "UNDEFINED");
                payload.Add("ID",  identification);
            }
            else
            {
                payload.Add("IS",  false);
                if (Parameters?.IdentificationType is String type)
                    payload.Add("IT",  type);
            }

            if (Parameters?.TariffText is String tariff)
                payload.Add("TT",  tariff);

            if (Parameters?.ChargePointIdType is String chargePointIdType &&
                Parameters.ChargePointId      is String chargePointId)
            {
                payload.Add("CT",  chargePointIdType);
                payload.Add("CI",  chargePointId);
            }

            return payload;

        }

        #endregion

        #region Reading(Timestamp, Value, Transaction)

        /// <summary>
        /// One reading, with the letter that says how far this meter's clock can
        /// be trusted.
        /// </summary>
        /// <remarks>
        /// "S" only when a time server actually answered. A meter that claimed a
        /// synchronised clock it does not have would be lying about the one
        /// thing a reading cannot be checked against afterwards.
        /// </remarks>
        public OCMFReadingToWrite Reading(DateTimeOffset  Timestamp,
                                          Decimal         Value,
                                          String?         Transaction)

            => new (
                   Timestamp,
                   Value,
                   Transaction,
                   TimeSync:  clockIsSynchronised() ? "S" : "I"
               );

        #endregion

    }

}
