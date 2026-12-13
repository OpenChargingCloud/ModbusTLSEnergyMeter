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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.chargy;
using cloud.charging.open.chargy.Crypto;
using cloud.charging.open.chargy.Formats.Alfen;
using cloud.charging.open.chargy.Formats.OCMF;

using cloud.charging.open.EnergyMeters.ModbusTLS.Signing;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Tests
{

    /// <summary>
    /// The keys this meter signs with, and whether what it signs can be
    /// checked.
    /// </summary>
    /// <remarks>
    /// Every one of these is a round trip through ChargyCore rather than
    /// through anything written here. A test that verified this meter's OCMF
    /// with this meter's own code would pass just as happily if both ends
    /// agreed on the same mistake - the wrong signature encoding, the wrong
    /// public key wrapper, a timestamp in a shape no reader accepts - and every
    /// one of those produces a document that looks correct and reads as a
    /// forgery.
    /// </remarks>
    public class SigningTests
    {

        #region Data

        private String?  workingDirectory;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            workingDirectory = Path.Combine(
                                   Path.GetTempPath(),
                                   "ModbusTLSEnergyMeterTests",
                                   Guid.NewGuid().ToString("N")
                               );

            Directory.CreateDirectory(workingDirectory);

        }

        [TearDown]
        public void TearDown()
        {

            if (workingDirectory is not null && Directory.Exists(workingDirectory))
            {
                try { Directory.Delete(workingDirectory, recursive: true); }
                catch { /* a file still held is not what is under test */ }
            }

        }

        #endregion


        #region AMeterMakesItselfAnIdentity_Once()

        /// <summary>
        /// The first start makes one key; every start after it makes none.
        /// </summary>
        /// <remarks>
        /// A meter that made a new identity whenever it came up would invalidate
        /// every reading it had ever signed, and would do it silently.
        /// </remarks>
        [Test]
        public void AMeterMakesItselfAnIdentity_Once()
        {

            var path   = Path.Combine(workingDirectory!, "keys");

            var first  = new MeterKeyStore(path);
            var made   = first.EnsureIdentity();

            Assert.Multiple(() => {
                Assert.That(made,                  Is.Not.Null);
                Assert.That(made!.Algorithm,       Is.EqualTo(MeterKeyStore.DefaultAlgorithm));
                Assert.That(made.IsDefault,        Is.True);
                Assert.That(first.Keys.Count(),    Is.EqualTo(1));
            });

            // The same store again, as a restart sees it.
            var again  = new MeterKeyStore(path);

            Assert.Multiple(() => {

                Assert.That(again.EnsureIdentity(), Is.Null,  "a restart must not make a second identity");
                Assert.That(again.Keys.Count(),     Is.EqualTo(1));

                // And it is the same key, not a new one that happens to be alone.
                Assert.That(again.Default?.Id,          Is.EqualTo(made!.Id));
                Assert.That(again.Default?.PublicKeyHEX, Is.EqualTo(made.PublicKeyHEX));

            });

        }

        #endregion

        #region AKeyStillSigns_AfterARestart()

        /// <summary>
        /// The private half survives a restart, which is the only thing that
        /// makes an identity an identity.
        /// </summary>
        [Test]
        public void AKeyStillSigns_AfterARestart()
        {

            var path    = Path.Combine(workingDirectory!, "keys");
            var before  = new MeterKeyStore(path);
            var key     = before.EnsureIdentity()!;

            var after   = new MeterKeyStore(path);
            var same    = after.Get(key.Id);

            Assert.That(same, Is.Not.Null, "the key should have been read back");

            var document = OCMFOf(after, same!, 42.5m);

            Assert.That(Verify(document, same!), Is.EqualTo(VerificationResult.ValidSignature));

        }

        #endregion

        #region TheLastKeyCannotBeRemoved()

        /// <summary>
        /// A meter with no signing key can still measure, and nothing it
        /// measures can be shown to have come from it.
        /// </summary>
        [Test]
        public void TheLastKeyCannotBeRemoved()
        {

            var store = new MeterKeyStore(Path.Combine(workingDirectory!, "keys"));
            var first = store.EnsureIdentity()!;

            Assert.Multiple(() => {
                Assert.That(store.TryRemove(first.Id, out var error), Is.False);
                Assert.That(error,                                    Does.Contain("only signing key"));
            });

            var second = store.Create("Ed25519", "a second one");

            Assert.Multiple(() => {

                Assert.That(store.TryRemove(first.Id, out _), Is.True, "now that there are two, either may go");

                // And removing the identity hands the title on rather than
                // leaving a store with keys and no identity among them.
                Assert.That(store.Default?.Id,   Is.EqualTo(second.Id));
                Assert.That(store.Keys.Count(),  Is.EqualTo(1));

            });

        }

        #endregion

        #region AKeyIsRemovedWhole_OrNotAtAll()

        /// <summary>
        /// A key whose private half somebody else holds open is not removed,
        /// and stays whole - in the store, on disk and at the next start; let
        /// go of, it goes, and nothing of it is left.
        /// </summary>
        /// <remarks>
        /// Deleted file by file, the key's meta.json went and its private.key
        /// stayed: the removal said it had failed, and the next start knew the
        /// key no longer, while its private half lay on disk with nothing that
        /// named it. Windows only: elsewhere an open file keeps nobody from
        /// renaming or deleting its directory.
        /// </remarks>
        [Test]
        [Platform("Win")]
        public void AKeyIsRemovedWhole_OrNotAtAll()
        {

            var path       = Path.Combine(workingDirectory!, "keys");
            var store      = new MeterKeyStore(path);
            var first      = store.EnsureIdentity()!;
            var second     = store.Create(MeterKeyStore.DefaultAlgorithm, "held open");
            var directory  = Path.Combine(path, second.Id);

            using (File.Open(Path.Combine(directory, "private.key"), FileMode.Open, FileAccess.Read, FileShare.Read))
            {

                Assert.Multiple(() => {

                    Assert.That(store.TryRemove(second.Id, out var error, out var notSaved, out _), Is.False, "a key whose private half is held open cannot go");
                    Assert.That(notSaved,                                              Is.True,  "the disk refused it, not the asking");
                    Assert.That(error,                                                 Does.Contain(second.Id));

                    Assert.That(store.Get(second.Id),                                  Is.Not.Null, "it is still this store's");
                    Assert.That(File.Exists(Path.Combine(directory, "meta.json")),     Is.True, "and whole on disk");
                    Assert.That(File.Exists(Path.Combine(directory, "private.key")),   Is.True);

                });

            }

            // As the next start sees it: the key is there, and the same.
            Assert.That(new MeterKeyStore(path).Get(second.Id)?.PublicKeyHEX, Is.EqualTo(second.PublicKeyHEX));

            // Let go of, it goes - all of it.
            Assert.Multiple(() => {
                Assert.That(store.TryRemove(second.Id, out var error, out _, out var leftBehind),  Is.True, error);
                Assert.That(leftBehind,                                                     Is.Null);
                Assert.That(Directory.GetDirectories(path).Select(Path.GetFileName),        Is.EquivalentTo(new[] { first.Id }));
                Assert.That(new MeterKeyStore(path).Get(second.Id),                         Is.Null);
            });

        }

        #endregion

        #region AKeySetAside_IsNotReadAgain()

        /// <summary>
        /// A key whose directory is set aside and then cannot be deleted is
        /// removed all the same: neither this store nor the next start knows it
        /// any more, and the removal says where what is left of it lies.
        /// </summary>
        [Test]
        public void AKeySetAside_IsNotReadAgain()
        {

            var path    = Path.Combine(workingDirectory!, "keys");
            var store   = new MeterKeyStore(path);
            var first   = store.EnsureIdentity()!;
            var second  = store.Create(MeterKeyStore.DefaultAlgorithm, "cannot be deleted");

            store.BeforeDeleting = aside => throw new IOException($"'{aside}' is held by somebody else.");

            Assert.That(store.TryRemove(second.Id, out var error, out _, out var leftBehind), Is.True, error);

            var again = new MeterKeyStore(path);

            Assert.Multiple(() => {

                Assert.That(leftBehind,                                               Is.Not.Null);
                Assert.That(Path.GetFileName(leftBehind),                             Does.StartWith(second.Id + ".").And.EndWith(".removed"));
                Assert.That(File.Exists(Path.Combine(leftBehind!, "private.key")),    Is.True, "left as it was, only renamed");

                Assert.That(store.Get(second.Id),                                     Is.Null, "gone from this store");
                Assert.That(again.Get(second.Id),                                     Is.Null, "and not read again at the next start");
                Assert.That(again.Keys.Select(key => key.Id),                         Is.EquivalentTo(new[] { first.Id }));
                Assert.That(again.LastError,                                          Is.Null);

            });

        }

        #endregion

        #region EveryAlgorithm_ProducesAnOCMFDocumentChargyVerifies(Algorithm)

        /// <summary>
        /// The point of all of it: whatever this meter signs an OCMF document
        /// with, ChargyCore reads it back and says the signature is good.
        /// </summary>
        /// <remarks>
        /// One case per algorithm, because they do not fail together. The ECDSA
        /// ones carry a DER signature and a SubjectPublicKeyInfo; EdDSA and
        /// ML-DSA carry an opaque signature over the payload itself and a raw
        /// public key. Getting either pair the wrong way round produces a
        /// document that is signed correctly and reads as invalid.
        /// </remarks>
        [TestCase("ECDSA-P256")]
        [TestCase("ECDSA-P384")]
        [TestCase("ECDSA-P521")]
        [TestCase("ECDSA-secp256k1")]
        [TestCase("Ed25519")]
        [TestCase("Ed448")]
        [TestCase("ML-DSA-44")]
        [TestCase("ML-DSA-65")]
        [TestCase("ML-DSA-87")]
        public void EveryAlgorithm_ProducesAnOCMFDocumentChargyVerifies(String Algorithm)
        {

            var store    = new MeterKeyStore(Path.Combine(workingDirectory!, "keys"));
            var key      = store.Create(Algorithm);

            var document = OCMFOf(store, key, 1234.567m);

            Assert.That(document, Does.StartWith("OCMF|"));

            Assert.That(Verify(document, key),
                        Is.EqualTo(VerificationResult.ValidSignature),
                        $"a document signed with {Algorithm} should verify");

        }

        #endregion

        #region TheAlgorithmsOfOCMF_AreThoseTested_AndNotTheAlfenCurve()

        /// <summary>
        /// The meter offers OCMF with exactly the algorithms the test above
        /// has Chargy verify - and not with the Alfen key's secp192r1, whose
        /// OCMF documents Chargy leaves unverified: asked to, the writer says
        /// so instead of writing one.
        /// </summary>
        [Test]
        public void TheAlgorithmsOfOCMF_AreThoseTested_AndNotTheAlfenCurve()
        {

            var tested = typeof(SigningTests).
                             GetMethod(nameof(EveryAlgorithm_ProducesAnOCMFDocumentChargyVerifies))!.
                             GetCustomAttributes(typeof(TestCaseAttribute), false).
                             Cast<TestCaseAttribute>().
                             Select(testCase => (String) testCase.Arguments[0]!);

            var store  = new MeterKeyStore(Path.Combine(workingDirectory!, "keys"));
            var alfen  = store.Create(MeterKeyStore.AlfenAlgorithm);

            Assert.Multiple(() => {

                Assert.That(OCMFWriter.SigningAlgorithms,                          Is.EquivalentTo(tested));
                Assert.That(OCMFWriter.AlgorithmFor(MeterKeyStore.AlfenAlgorithm), Is.Null);

                Assert.That(() => OCMFOf(store, alfen, 1234.567m),
                            Throws.ArgumentException.With.Message.Contains(MeterKeyStore.AlfenAlgorithm));

            });

        }

        #endregion

        #region AChangedDocument_StopsVerifying()

        /// <summary>
        /// A signature that verified whatever the payload said would not be
        /// worth computing.
        /// </summary>
        [Test]
        public void AChangedDocument_StopsVerifying()
        {

            var store     = new MeterKeyStore(Path.Combine(workingDirectory!, "keys"));
            var key       = store.EnsureIdentity()!;

            var document  = OCMFOf(store, key, 1000m);
            var tampered  = document.Replace("1000.0", "9999.0");

            Assert.That(tampered, Is.Not.EqualTo(document), "the test needs the reading to actually change");

            Assert.That(Verify(tampered, key), Is.EqualTo(VerificationResult.InvalidSignature));

        }

        #endregion

        #region ADocumentIsNotVerifiedByAnotherMetersKey()

        /// <summary>
        /// Two meters, and the reading of one does not check out against the
        /// other.
        /// </summary>
        [Test]
        public void ADocumentIsNotVerifiedByAnotherMetersKey()
        {

            var ours    = new MeterKeyStore(Path.Combine(workingDirectory!, "ours"));
            var theirs  = new MeterKeyStore(Path.Combine(workingDirectory!, "theirs"));

            var ourKey    = ours.  EnsureIdentity()!;
            var theirKey  = theirs.EnsureIdentity()!;

            var document  = OCMFOf(ours, ourKey, 17m);

            Assert.Multiple(() => {
                Assert.That(Verify(document, ourKey),   Is.EqualTo(VerificationResult.ValidSignature));
                Assert.That(Verify(document, theirKey), Is.EqualTo(VerificationResult.InvalidSignature));
            });

        }

        #endregion

        #region TheTimestampHasTheShapeOCMFInsistsOn()

        /// <summary>
        /// A comma before exactly three milliseconds, an offset with no colon,
        /// and one letter for how far the clock can be trusted.
        /// </summary>
        /// <remarks>
        /// None of that is what "o" or "s" produces, and a timestamp in any
        /// other shape makes the whole reading unreadable rather than merely
        /// oddly formatted.
        /// </remarks>
        [Test]
        public void TheTimestampHasTheShapeOCMFInsistsOn()
        {

            var moment = new DateTimeOffset(2026, 9, 16, 8, 57, 44, 337, TimeSpan.Zero);

            Assert.That(OCMFWriter.Timestamp(moment, "S"),
                        Is.EqualTo("2026-09-16T08:57:44,337+0000 S"));

            Assert.That(OCMFWriter.Timestamp(moment.ToOffset(TimeSpan.FromHours(2)), "I"),
                        Is.EqualTo("2026-09-16T10:57:44,337+0200 I"));

        }

        #endregion


        #region AnAlfenRecord_IsWhatTheReaderWouldRebuildAndSign()

        /// <summary>
        /// The 82 bytes in the right order, the key compressed, the signature a
        /// bare r and s - established one link at a time, because the Alfen
        /// layout has no separators and no field names, and one value written a
        /// byte to the left of where it belongs produces a record that parses,
        /// reads plausibly, and fails its signature.
        /// </summary>
        /// <remarks>
        /// Five links. ChargyCore parses the record; every field comes back as
        /// it went in; the buffer its verifier would rebuild from those fields
        /// is byte for byte the one that was signed; the signature checks out
        /// over that buffer with the curve and the suite ChargyCore itself
        /// would use - and then ChargyCore's own AlfenCrypt01 verifies it.
        ///
        /// The last one used to be missing, and not because anything written
        /// here failed it: VerifyMeasurement needs the back-reference from a
        /// reading to its measurement, and Measurement's constructor used to
        /// leave that null for every reading handed to it. That is fixed in
        /// ChargyCore, so the chain can be closed here.
        /// </remarks>
        [Test]
        public void AnAlfenRecord_IsWhatTheReaderWouldRebuildAndSign()
        {

            var store   = new MeterKeyStore(Path.Combine(workingDirectory!, "keys"));
            var key     = store.Create(MeterKeyStore.AlfenAlgorithm);

            var record  = AlfenWriter.Build(
                              store,
                              key,
                              new DateTimeOffset(2026, 9, 16, 10, 0, 0, TimeSpan.Zero),
                              Value:                    123456,
                              Scale:                    0,
                              MeterId:                  "0102030405060708090A",
                              AdapterId:                "0A0B0C0D0E0F10111213",
                              AdapterFirmware:          "v1.0",
                              AdapterFirmwareChecksum:  "ABCD",
                              OBIS:                     "1-0:1.8.0",
                              Transaction:              "B",
                              SecondsIndex:             1000,
                              SessionId:                7,
                              Pagination:               1,
                              Authorization:            "TESTTAG01"
                          );

            #region It is six fields of the lengths the format prescribes

            Assert.That(record, Does.StartWith("AP;0;3;"));

            var fields = record.Split(';');

            Assert.Multiple(() => {
                Assert.That(fields[3].FromBASE32().Length, Is.EqualTo(25), "the public key is 25 bytes");
                Assert.That(fields[4].FromBASE32().Length, Is.EqualTo(82), "the data set is 82 bytes");
                Assert.That(fields[5].FromBASE32().Length, Is.EqualTo(48), "the signature is 48 bytes");
            });

            #endregion

            #region ChargyCore reads it back, and reads back what went in

            var parsed = new AlfenFormat(I18NDictionary.Default()).TryParseText(record);

            Assert.That(parsed, Is.InstanceOf<ChargeTransparencyRecord>(),
                        $"ChargyCore should read this back: {(parsed as SessionCryptoResult)?.Message?.ToString() ?? parsed.ToString()}");

            var session      = ((ChargeTransparencyRecord) parsed).ChargingSessions.First();
            var measurement  = session.Measurements.First();
            var alfen        = (AlfenMeasurement) measurement;
            var value        = measurement.Values.First();
            var mine         = fields[4].FromBASE32();

            Assert.Multiple(() => {
                Assert.That(alfen.AdapterId,                 Is.EqualTo("0a0b0c0d0e0f10111213"));
                Assert.That(alfen.AdapterFWVersion,          Is.EqualTo("v1.0"));
                Assert.That(alfen.EnergyMeterId,             Is.EqualTo("0102030405060708090a"));
                Assert.That(alfen.OBIS,                      Is.EqualTo("1-0:1.8.0*0"));
                Assert.That(alfen.UnitEncoded,               Is.EqualTo(30),     "30 is Wh");
                Assert.That(value.Value,                     Is.EqualTo(123456));
                Assert.That(value.SecondsIndex,              Is.EqualTo(1000));
                Assert.That(session.AuthorizationStart?.Id,  Is.EqualTo("TESTTAG01"));
                Assert.That(session.InternalSessionId,       Is.EqualTo("7"));
            });

            #endregion

            #region The buffer its verifier would rebuild is the one that was signed

            // Assembled exactly as AlfenCrypt01 assembles it, from the values it
            // would have. One byte of difference here would fail the signature
            // for a reason that has nothing to do with the meter being honest.
            var theirs = new Byte[82];

            ChargyLib.SetHex        (theirs, alfen.AdapterId,                            0);
            ChargyLib.SetText       (theirs, alfen.AdapterFWVersion,                    10);
            ChargyLib.SetHex        (theirs, alfen.AdapterFWChecksum,                   14);
            ChargyLib.SetHex        (theirs, alfen.EnergyMeterId,                       16);
            ChargyLib.SetHex        (theirs, value.StatusMeter   ?? "",                 26, true);
            ChargyLib.SetHex        (theirs, value.StatusAdapter ?? "",                 28, true);
            ChargyLib.SetUInt32     (theirs, (UInt32) (value.SecondsIndex ?? 0),        30, true);
            ChargyLib.SetTimestamp32(theirs, value.Timestamp,                           34, AddMeterOffset: false);
            ChargyLib.SetHex        (theirs, ChargyLib.OBIS2Hex(alfen.OBIS ?? ""),      38);
            ChargyLib.SetInt8       (theirs, alfen.UnitEncoded ?? 0,                    44);
            ChargyLib.SetInt8       (theirs, alfen.Scale,                               45);
            ChargyLib.SetUInt64     (theirs, value.Value,                               46, true);
            ChargyLib.SetText       (theirs, session.AuthorizationStart?.Id ?? "",      54);
            ChargyLib.SetUInt32     (theirs, UInt32.Parse(session.InternalSessionId!),  74, true);
            ChargyLib.SetUInt32     (theirs, UInt32.Parse(value.PaginationId!),         78, true);

            Assert.That(mine, Is.EqualTo(theirs), "the reader would rebuild exactly the bytes that were signed");

            #endregion

            #region And the signature checks out over them

            var suite = MeterKeyStore.SuiteFor(MeterKeyStore.AlfenAlgorithm)!;

            Assert.That(
                suite.Verify(
                    System.Security.Cryptography.SHA256.HashData(theirs),
                    fields[5].FromBASE32(),
                    MeterPublicKey.ForAlfen(key),
                    // Both halves of s turn up in the field, so the reader
                    // accepts either and so does this.
                    new SignatureOptions(Prehashed: true, LowS: false)
                ),
                Is.True
            );

            #endregion

            #region ... and ChargyCore says so itself

            var energyMeter = ((ChargeTransparencyRecord) parsed).ChargingStations.
                                  First().EVSEs.First().EnergyMeters.First();

            var verdict     = new AlfenCrypt01(I18NDictionary.Default(), _ => energyMeter).
                                  VerifyMeasurement(value);

            Assert.That(verdict.Status, Is.EqualTo(VerificationResult.ValidSignature),
                        String.Join("; ", verdict.Errors.Select(problem => problem.ToString())));

            #endregion

        }

        #endregion



        #region AnOpenSession_SurvivesARestart()

        /// <summary>
        /// A car left plugged in while the software is restarted is the
        /// ordinary case, not the strange one.
        /// </summary>
        /// <remarks>
        /// Everything the document at the end needs has to come back with it:
        /// when it began, what the meter stood at, which key it is signed with,
        /// and who was identified - a session that came back without the last
        /// of those would produce a document quietly missing the person it was
        /// for.
        /// </remarks>
        [Test]
        public void AnOpenSession_SurvivesARestart()
        {

            var path    = Path.Combine(workingDirectory!, "sessions");

            var before  = new ChargingSessions(path);

            Assert.That(before.TryStart(12.5m, "key-1", "DEADBEEF01", "ISO14443",
                                        out var started, out _), Is.True);

            // The same store again, as a restart opens it.
            var after   = new ChargingSessions(path);
            var resumed = after.Current;

            Assert.That(resumed, Is.Not.Null, "the session should still be running");

            Assert.Multiple(() => {
                Assert.That(resumed!.Id,                  Is.EqualTo(started!.Id));
                Assert.That(resumed.StartedAt,            Is.EqualTo(started.StartedAt));
                Assert.That(resumed.StartValue,           Is.EqualTo(12.5m));
                Assert.That(resumed.KeyId,                Is.EqualTo("key-1"));
                Assert.That(resumed.Identification,       Is.EqualTo("DEADBEEF01"));
                Assert.That(resumed.IdentificationType,   Is.EqualTo("ISO14443"));
            });

            // And it can still be stopped, which is the whole point.
            Assert.That(after.TryStop(out var stopped, out _), Is.True);
            Assert.That(stopped!.Id,                           Is.EqualTo(started!.Id));

        }

        #endregion

        #region AStoppedSession_DoesNotComeBack()

        /// <summary>
        /// A session that was stopped is over. Coming back after a restart
        /// would let it be stopped a second time, into a second document for
        /// one charging session.
        /// </summary>
        [Test]
        public void AStoppedSession_DoesNotComeBack()
        {

            var path   = Path.Combine(workingDirectory!, "sessions");

            var before = new ChargingSessions(path);

            before.TryStart(1m, "key-1", null, null, out _, out _);
            before.TryStop(out _, out _);

            var after  = new ChargingSessions(path);

            Assert.Multiple(() => {
                Assert.That(after.Current,                        Is.Null);
                Assert.That(after.TryStop(out _, out var problem), Is.False);
                Assert.That(problem,                               Does.Contain("nothing to stop"));
            });

        }

        #endregion

        #region ThePaginationCounters_CarryOnAcrossARestart()

        /// <summary>
        /// OCMF numbers every document a meter signs so that a gap in the
        /// numbering is visible. A restart that set the count back to one would
        /// make a hundred documents share ten numbers.
        /// </summary>
        [Test]
        public void ThePaginationCounters_CarryOnAcrossARestart()
        {

            var path   = Path.Combine(workingDirectory!, "sessions");

            var before = new ChargingSessions(path);

            Assert.That(before.NextTransaction(), Is.EqualTo(1));
            Assert.That(before.NextTransaction(), Is.EqualTo(2));
            Assert.That(before.NextFiscal(),      Is.EqualTo(1));

            var after  = new ChargingSessions(path);

            Assert.Multiple(() => {

                Assert.That(after.NextTransaction(), Is.EqualTo(3));

                // Two sequences, and a gap in one is not a gap in the other.
                Assert.That(after.NextFiscal(),      Is.EqualTo(2));

            });

        }

        #endregion


        #region ATimestampSurvivesBeingWrittenDownAndReadBack()

        /// <summary>
        /// The instant that goes into one of this meter's files is the instant
        /// that comes out of it.
        /// </summary>
        /// <remarks>
        /// Newtonsoft looks at every string while it parses and turns the ones
        /// that look like a timestamp into a local DateTime. What comes back out
        /// of such a token has lost its fraction of a second and is wrong by the
        /// machine's offset from UTC - which is invisible in a field nothing
        /// computes with, and moved a charging session two hours into the past
        /// the first time one was read back after a restart.
        ///
        /// Pinned with a fraction and on a summer date, because on a machine at
        /// UTC in January the broken version passes.
        /// </remarks>
        [Test]
        public void ATimestampSurvivesBeingWrittenDownAndReadBack()
        {

            var moment = new DateTimeOffset(2026, 7, 14, 12, 29, 32, 243, TimeSpan.Zero);

            var json   = MeterJSON.Parse(
                             new JObject(
                                 new JProperty("when", moment.UtcDateTime.ToString("o"))
                             ).ToString()
                         );

            Assert.Multiple(() => {

                Assert.That(MeterJSON.Moment(json["when"]),  Is.EqualTo(moment));

                // And the unguarded way, so the test says what it is guarding
                // against rather than only that it is guarded.
                Assert.That(Newtonsoft.Json.Linq.JObject.Parse(json.ToString())["when"]!.Type,
                            Is.EqualTo(JTokenType.Date),
                            "Newtonsoft parses this into a DateTime unless it is told not to");

            });

        }

        #endregion

        #region StoppingWithAMissingKey_LeavesTheSessionRunning()

        /// <summary>
        /// Stopping a session whose signing key is gone refuses the stop and
        /// leaves the session running rather than losing it.
        /// </summary>
        [Test]
        public async Task StoppingWithAMissingKey_LeavesTheSessionRunning()
        {

            var keysPath     = Path.Combine(workingDirectory!, "keys");
            var sessionsPath = Path.Combine(workingDirectory!, "sessions");

            var keys         = new MeterKeyStore(keysPath);
            var first        = keys.EnsureIdentity()!;
            var second       = keys.Create(MeterKeyStore.DefaultAlgorithm, "spare");

            var sessions     = new ChargingSessions(sessionsPath);
            var wh           = 10_000m;

            using var signer = new SessionSigner(
                                   sessions,
                                   keys,
                                   () => Task.FromResult(wh),
                                   () => new MeterDescription("meter-test-001", "1.0.0", "DemoMeter-3P"),
                                   () => true,
                                   () => { }
                               );

            var started = await signer.Start(SessionParameters.Nothing, first);
            Assert.That(started.Value, Is.Not.Null);

            // Remove the key that started the session (possible because a second key exists).
            Assert.That(keys.TryRemove(first.Id, out var removeError), Is.True, removeError);

            wh = 15_000m;
            var stopped = await signer.Stop();

            Assert.Multiple(() => {
                Assert.That(stopped.Value,          Is.Null);
                Assert.That(stopped.Refusal?.Kind,  Is.EqualTo(SessionRefusalKind.NoKey));
                Assert.That(sessions.Current,       Is.Not.Null, "a refused stop must leave the session running");
                Assert.That(sessions.Current!.Id,   Is.EqualTo(started.Value!.Session.Id));
                Assert.That(new ChargingSessions(sessionsPath).Current?.Id, Is.EqualTo(started.Value.Session.Id),
                            "and still on disk for a restart");
            });

        }

        #endregion

        #region ConcurrentEnsureIdentity_CreatesOnlyOneKey()

        /// <summary>
        /// Two callers asking for the initial identity at the same time end up
        /// with exactly one key on disk.
        /// </summary>
        [Test]
        public async Task ConcurrentEnsureIdentity_CreatesOnlyOneKey()
        {

            var path  = Path.Combine(workingDirectory!, "concurrent-keys");
            var store = new MeterKeyStore(path);

            var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(store.EnsureIdentity)));

            Assert.Multiple(() => {
                Assert.That(results.Count(key => key is not null), Is.EqualTo(1));
                Assert.That(store.Keys.Count(),                    Is.EqualTo(1));
                Assert.That(new MeterKeyStore(path).Keys.Count(),  Is.EqualTo(1));
            });

        }

        #endregion

        #region (private) Helpers

        /// <summary>
        /// One fiscal reading, signed.
        /// </summary>
        private static String OCMFOf(MeterKeyStore  Store,
                                     MeterKey       Key,
                                     Decimal        Value)

            => OCMFWriter.Build(
                   Store,
                   Key,
                   new JObject(
                       new JProperty("FV",  "1.0"),
                       new JProperty("GI",  "Vanaheimr ModbusTLSEnergyMeter"),
                       new JProperty("GS",  "meter-test-001"),
                       new JProperty("MV",  "Vanaheimr"),
                       new JProperty("MM",  "DemoMeter-3P"),
                       new JProperty("MS",  "meter-test-001"),
                       new JProperty("PG",  "F1")
                   ),
                   [
                       new OCMFReadingToWrite(
                           new DateTimeOffset(2026, 9, 16, 10, 0, 0, TimeSpan.Zero),
                           Value,
                           null
                       )
                   ]
               );

        /// <summary>
        /// What ChargyCore makes of a document, checked against the public key
        /// in the shape that document's algorithm wants it.
        /// </summary>
        private static VerificationResult Verify(String    Document,
                                                 MeterKey  Key)
        {

            var scanned = new OCMFDocumentScanner().Scan([ Document ]);

            if (scanned.Documents.Count == 0)
                return VerificationResult.UnknownSignatureFormat;

            var (publicKey, encoding) = MeterPublicKey.ForOCMF(Key);

            return new OCMFSignatureValidator(I18NDictionary.Default()).
                       Validate(scanned.Documents[0], publicKey, encoding);

        }

        #endregion

    }

}
