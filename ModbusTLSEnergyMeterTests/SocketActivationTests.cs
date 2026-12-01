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

using System.Net.Sockets;
using System.Text;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.PKI;

using cloud.charging.open.protocols.WWCP.Node.Systemd;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using cloud.charging.open.EnergyMeters.ModbusTLS.CommandLine;

using HermodModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.Modbus.ModbusTCPClient;
using NetIPAddress          = System.Net.IPAddress;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Tests
{

    /// <summary>
    /// The meter started by systemd from its .socket unit (socket activation):
    /// Modbus/TLS accepted on the socket systemd handed over, which stays open
    /// while the meter restarts - and the unit --systemd-socket writes.
    /// </summary>
    public class SocketActivationTests
    {

        #region Data

        private String?                          workingDirectory;
        private String?                          pkiDirectory;
        private readonly List<ModbusTLSEnergyMeter>  made  = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            workingDirectory = Path.Combine(
                                   Path.GetTempPath(),
                                   "ModbusTLSEnergyMeterTests",
                                   "socket-" + Guid.NewGuid().ToString("N")[..12]
                               );

            Directory.CreateDirectory(workingDirectory);

            pkiDirectory = Path.Combine(workingDirectory, "pki");

            await new ModbusPKI().BuildPKI(pkiDirectory);

        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var meter in made)
                await meter.DisposeAsync();

            made.Clear();

            TestAuthorities.RemoveInstalled(pkiDirectory);

            if (workingDirectory is not null && Directory.Exists(workingDirectory))
            {
                try { Directory.Delete(workingDirectory, recursive: true); }
                catch { /* a file the meter still holds is not what is under test */ }
            }

        }

        #endregion


        #region AMeterStartedBySystemd_AcceptsModbusTLSOnTheSocketItWasHanded_AndLeavesItOpen()

        /// <summary>
        /// Handed a listening socket on its Modbus/TLS port, the meter binds no
        /// port of its own for it, answers Modbus/TLS on that socket, says so in
        /// its log and has nothing to warn about it; let go of, it leaves the
        /// socket open, and the meter started next - systemd restarting it -
        /// answers on the same socket again.
        /// </summary>
        [Test]
        public async Task AMeterStartedBySystemd_AcceptsModbusTLSOnTheSocketItWasHanded_AndLeavesItOpen()
        {

            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new System.Net.IPEndPoint(NetIPAddress.Loopback, 0));
            socket.Listen();

            var modbusPort = IPPort.Parse(((System.Net.IPEndPoint) socket.LocalEndPoint!).Port);

            for (var start = 1; start <= 2; start++)
            {

                var meter = await Started(socket, modbusPort, $"meter-socket-{start}");

                await ReadAsAsync(meter, SunSpecRoles.ReadOnly);

                var systemd = meter.Log.Recent(200, Tag: "systemd").Select(entry => entry.Message).ToArray();

                Assert.Multiple(() => {
                    Assert.That(systemd.Any(message => message.StartsWith("Modbus/TLS accepts on the socket systemd handed over", StringComparison.Ordinal)),
                                Is.True,
                                $"Start {start}: the log does not say Modbus/TLS took the socket: {String.Join(" | ", systemd)}");
                    Assert.That(systemd.Any(message => message.Contains("nobody is accepted on it", StringComparison.Ordinal)),
                                Is.False,
                                $"Start {start}: the socket was said to be taken by no listener.");
                });

                made.Remove(meter);
                await meter.DisposeAsync();

                Assert.Multiple(() => {
                    Assert.That(socket.SafeHandle.IsClosed, Is.False, $"Start {start}: the meter closed the socket systemd handed over.");
                    Assert.That(socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection), Is.Not.EqualTo(0),
                                $"Start {start}: the socket no longer listens.");
                });

            }

        }

        #endregion

        #region TheSocketUnit_HoldsTheMetersPorts()

        /// <summary>
        /// --systemd-socket's unit: Modbus/TLS, the web interface and SSH on
        /// 127.0.0.1; with --any on every address of both families; with
        /// --listen Modbus/TLS on that address alone; and no SSH with --no-ssh.
        /// </summary>
        [Test]
        public void TheSocketUnit_HoldsTheMetersPorts()
        {

            var sshPort    = SSHSettings.DefaultPortFor(ModbusTLSEnergyMeter.DefaultHTTPPort);

            var loopback   = MeterSystemdUnit.SocketOf(IPPort.Parse(802), null, null, NoSSH: false, AnyAddress: false);
            var any        = MeterSystemdUnit.SocketOf(IPPort.Parse(802), IPPort.Parse(8080), null, NoSSH: true, AnyAddress: true);
            var listenV4   = MeterSystemdUnit.SocketOf(IPPort.Parse(802), null, IPPort.Parse(2222), NoSSH: false, AnyAddress: false, NetIPAddress.Parse("192.168.7.20"));
            var listenV6   = MeterSystemdUnit.SocketOf(IPPort.Parse(802), null, null, NoSSH: true, AnyAddress: false, NetIPAddress.Parse("fd00::7"));

            Assert.Multiple(() => {

                Assert.That(loopback, Does.Contain($"\n[Socket]\nListenStream=127.0.0.1:802\nListenStream=127.0.0.1:{ModbusTLSEnergyMeter.DefaultHTTPPort}\nListenStream=127.0.0.1:{sshPort}\n\n"));
                Assert.That(loopback, Does.Contain("/etc/systemd/system/modbustlsenergymeter.socket"));

                Assert.That(any,      Does.Contain("\n[Socket]\nListenStream=802\nListenStream=8080\nBindIPv6Only=both\n"));

                Assert.That(listenV4, Does.Contain($"\n[Socket]\nListenStream=127.0.0.1:{ModbusTLSEnergyMeter.DefaultHTTPPort}\nListenStream=127.0.0.1:2222\nListenStream=192.168.7.20:802\n\n"));

                Assert.That(listenV6, Does.Contain($"\n[Socket]\nListenStream=127.0.0.1:{ModbusTLSEnergyMeter.DefaultHTTPPort}\nListenStream=[fd00::7]:802\n\n"));

            });

        }

        #endregion


        #region AMeterStartedBySystemd_AcceptsWhatReadsItOnTheSocketItWasHanded()

        /// <summary>
        /// Where its configuration file switches the WebSocket server of what
        /// reads the meter on, and systemd hands over a socket on that port as
        /// well - as the unit --systemd-socket writes then has it -, the meter
        /// takes that one too: it answers on it, says so, and no socket is left
        /// that no listener took.
        /// </summary>
        [Test]
        public async Task AMeterStartedBySystemd_AcceptsWhatReadsItOnTheSocketItWasHanded()
        {

            using var modbus   = Listening();
            using var readers  = Listening();

            var readersPort    = ((System.Net.IPEndPoint) readers.LocalEndPoint!).Port;

            var meter          = await Started(modbus,
                                               IPPort.Parse(((System.Net.IPEndPoint) modbus.LocalEndPoint!).Port),
                                               "meter-socket-readers",
                                               new JObject(
                                                   new JProperty(MessageServerConfiguration.DefaultSectionName, new JObject(
                                                       new JProperty("enabled",               true),
                                                       new JProperty("address",               "127.0.0.1"),
                                                       new JProperty("port",                  readersPort),
                                                       new JProperty("clientAuthentication",  new JArray("httpAuthWithoutTLS"))
                                                   ))
                                               ),
                                               readers);

            var systemd        = meter.Log.Recent(200, Tag: "systemd").Select(entry => entry.Message).ToArray();

            // An HTTP request on the readers' socket: whatever the answer, it
            // is the meter's - nobody else accepts on that socket.
            using var client   = new TcpClient();
            await client.ConnectAsync(NetIPAddress.Loopback, readersPort);

            var stream         = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: 127.0.0.1:{readersPort}\r\nConnection: close\r\n\r\n"));

            var buffer         = new Byte[64];
            using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var read           = await stream.ReadAsync(buffer, timeout.Token);

            Assert.Multiple(() => {
                Assert.That(systemd.Count(message => message.Contains("accepts on the socket systemd handed over", StringComparison.Ordinal)),
                            Is.EqualTo(2),
                            $"Not both sockets were said to be taken: {String.Join(" | ", systemd)}");
                Assert.That(systemd.Any(message => message.StartsWith("The WebSocket server of", StringComparison.Ordinal) &&
                                                   message.Contains($":{readersPort}", StringComparison.Ordinal)),
                            Is.True,
                            $"The readers' server did not say it took its socket: {String.Join(" | ", systemd)}");
                Assert.That(systemd.Any(message => message.Contains("nobody is accepted on it", StringComparison.Ordinal)),
                            Is.False,
                            "A socket was said to be taken by no listener.");
                Assert.That(Encoding.ASCII.GetString(buffer, 0, read), Does.StartWith("HTTP/1.1 "),
                            "Nothing answered HTTP on the readers' socket.");
            });

            // Let go of before the sockets are closed - systemd closes them
            // never -, the meter leaves both of them open and listening.
            made.Remove(meter);
            await meter.DisposeAsync();

            Assert.Multiple(() => {
                foreach (var (socket, name) in new[] { (modbus, "Modbus/TLS"), (readers, "the readers'") })
                {
                    Assert.That(socket.SafeHandle.IsClosed, Is.False, $"The meter closed {name} socket systemd handed over.");
                    Assert.That(socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection), Is.Not.EqualTo(0),
                                $"{name} socket no longer listens.");
                }
            });

        }

        #endregion

        #region TheSocketUnit_HoldsThePortOfWhatReadsTheMeter_WhereTheConfigurationSwitchesItOn()

        /// <summary>
        /// The "webSocketServer" section of the configuration file, read as the
        /// meter reads it, and what --systemd-socket makes of it: no port where
        /// there is no file, no section or the section does not switch the
        /// server on; 2357 on 0.0.0.0 where it names neither; its address and
        /// port where it names them, IPv6 in brackets; a section that is no
        /// object refused. The unit says the port after the meter's own.
        /// </summary>
        [Test]
        public void TheSocketUnit_HoldsThePortOfWhatReadsTheMeter_WhereTheConfigurationSwitchesItOn()
        {

            String? ListenOf(JToken? Section)
            {

                var file = new WWCPConfigFile(Path.Combine(workingDirectory!, Guid.NewGuid().ToString("N")[..8] + ".json"));

                if (Section is not null)
                    File.WriteAllText(file.Path, new JObject(new JProperty(MessageServerConfiguration.DefaultSectionName, Section)).ToString());

                Assert.That(ModbusTLSEnergyMeter.TryReadMeterReaderServer(file, out var configuration, out var error), Is.True, error);

                return MeterSystemdUnit.MeterReadersListenOf(configuration);

            }

            var refusedFile  = new WWCPConfigFile(Path.Combine(workingDirectory!, "refused.json"));
            File.WriteAllText(refusedFile.Path, new JObject(new JProperty(MessageServerConfiguration.DefaultSectionName, 7)).ToString());

            var refused      = ModbusTLSEnergyMeter.TryReadMeterReaderServer(refusedFile, out _, out var refusedBecause);

            var unit         = MeterSystemdUnit.SocketOf(IPPort.Parse(802), IPPort.Parse(8080), null, NoSSH: true, AnyAddress: true,
                                                         MeterReaders: new MessageServerConfiguration(Enabled: true));
            var none         = MeterSystemdUnit.SocketOf(IPPort.Parse(802), IPPort.Parse(8080), null, NoSSH: true, AnyAddress: true,
                                                         MeterReaders: new MessageServerConfiguration(Enabled: false));

            Assert.Multiple(() => {

                Assert.That(ListenOf(null),                                                       Is.Null);
                Assert.That(ListenOf(new JObject(new JProperty("port", 4000))),                   Is.Null);
                Assert.That(ListenOf(new JObject(new JProperty("enabled", false))),               Is.Null);
                Assert.That(ListenOf(new JObject(new JProperty("enabled", true))),                Is.EqualTo($"ListenStream=0.0.0.0:{ModbusTLSEnergyMeter.MeterReaderServerDefaultTCPPort}"));
                Assert.That(ListenOf(new JObject(new JProperty("enabled", true),
                                                 new JProperty("address", "192.168.7.20"),
                                                 new JProperty("port",    4000))),                Is.EqualTo("ListenStream=192.168.7.20:4000"));
                Assert.That(ListenOf(new JObject(new JProperty("enabled", true),
                                                 new JProperty("address", "::1"),
                                                 new JProperty("port",    4000))),                Is.EqualTo("ListenStream=[::1]:4000"));

                Assert.That(refused,         Is.False);
                Assert.That(refusedBecause,  Does.Contain("must be an object"));

                Assert.That(unit, Does.Contain($"\n[Socket]\nListenStream=802\nListenStream=8080\n{MeterSystemdUnit.ReadersComment}\n" +
                                               $"ListenStream=0.0.0.0:{ModbusTLSEnergyMeter.MeterReaderServerDefaultTCPPort}\nBindIPv6Only=both\n"));
                Assert.That(none, Does.Contain("\n[Socket]\nListenStream=802\nListenStream=8080\nBindIPv6Only=both\n"));

            });

        }

        #endregion


        #region (helper) Listening()

        /// <summary>
        /// A socket listening on a free port of 127.0.0.1, as systemd holds one.
        /// </summary>
        private static Socket Listening()
        {

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new System.Net.IPEndPoint(NetIPAddress.Loopback, 0));
            socket.Listen();

            return socket;

        }

        #endregion

        #region (helper) Started(Socket, ModbusPort, SerialNumber, Configuration = null, params MoreSockets)

        /// <summary>
        /// A meter whose Modbus/TLS port is the given socket's, handed that
        /// socket - and the more ones - as systemd hands them over, with the
        /// given configuration file, and started.
        /// </summary>
        private async Task<ModbusTLSEnergyMeter> Started(Socket           Socket,
                                                         IPPort           ModbusPort,
                                                         String           SerialNumber,
                                                         JObject?         Configuration  = null,
                                                         params Socket[]  MoreSockets)
        {

            var meter = await TestPorts.StartedOnFreshPorts(() => {

                var here  = Path.Combine(workingDirectory!, Guid.NewGuid().ToString("N")[..8]);

                Directory.CreateDirectory(here);

                if (Configuration is not null)
                    File.WriteAllText(Path.Combine(here, WWCPConfigFile.DefaultFileName), Configuration.ToString());

                var fresh = new ModbusTLSEnergyMeter(
                                SerialNumber:       SerialNumber,
                                ServerPfxPath:      Path.Combine(pkiDirectory!, "server.pfx"),
                                ServerPfxPassword:  "demo",
                                ClientCACertPath:   Path.Combine(pkiDirectory!, "issuing-clients-ca.crt"),
                                ListenAddress:      NetIPAddress.Loopback,
                                ListenPort:         ModbusPort,
                                HTTPHostname:       IPv4Address.Localhost,
                                HTTPPort:           TestPorts.Free(),
                                DataPath:           Path.Combine(here, "data"),
                                ConfigFile:         new WWCPConfigFile(Path.Combine(here, WWCPConfigFile.DefaultFileName)),
                                LogToConsole:       false
                            );

                fresh.HandedOverSockets = new SystemdSockets([ .. new[] { Socket }.Concat(MoreSockets).
                                                                      Select(socket => new HandedOverSocket("modbustlsenergymeter.socket", socket)) ]);

                return fresh;

            });

            made.Add(meter);

            return meter;

        }

        #endregion

        #region (helper) ReadAsAsync(Meter, Role)

        /// <summary>
        /// Read the whole register block of the given meter over Modbus/TLS,
        /// with the client certificate of the given role.
        /// </summary>
        private async Task ReadAsAsync(ModbusTLSEnergyMeter  Meter,
                                       String                Role)
        {

            var certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                   Path.Combine(pkiDirectory!, $"client-{Role}.pfx"),
                                   "demo",
                                   X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                               ).
                               OfType<X509Certificate2>().
                               ToArray();

            var leaf       = certificates.Single(certificate =>  certificate.HasPrivateKey && !IsCertificateAuthority(certificate));
            var issuingCA  = certificates.Single(certificate =>  IsCertificateAuthority(certificate) &&
                                                                 certificate.Subject.Contains("Issuing Clients CA", StringComparison.Ordinal));

            using var client = new HermodModbusTCPClient(
                                   IPv4Address.Localhost,
                                   Meter.ListenPort,
                                   UnitAddress:                 1,
                                   StartingAddressOffset:       1,
                                   RemoteCertificateValidator:  (a, b, c, d, e) => TLSValidationResult.Success(),
                                   ClientCert:                  leaf,
                                   ClientCertificateChain:      [ leaf, issuingCA ],
                                   TLSProtocol:                 SslProtocols.Tls12 | SslProtocols.Tls13,
                                   PreferIPv4:                  true,
                                   RequestTimeout:              TimeSpan.FromSeconds(10),
                                   MaxNumberOfRetries:          1
                               );

            var connected = await client.ReconnectAsync();

            Assert.That(connected.IsSuccess, Is.True, $"'{Role}' could not connect");

            try
            {
                var read = await client.ReadHoldingRegisters(
                                     SunSpecMeterMap.BaseAddress,
                                     SunSpecMeterMap.RegisterCount
                                 );

                Assert.That(read.HoldingRegisters.Count(), Is.EqualTo(SunSpecMeterMap.RegisterCount), "the meter did not answer with its registers");
            }
            finally
            {
                await client.Close();
            }

        }

        private static Boolean IsCertificateAuthority(X509Certificate2 Certificate)

            => Certificate.Extensions.
                   OfType<X509BasicConstraintsExtension>().
                   Any(extension => extension.CertificateAuthority);

        #endregion

    }

}
