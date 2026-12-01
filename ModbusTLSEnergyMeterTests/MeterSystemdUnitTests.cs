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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.EnergyMeters.ModbusTLS.CommandLine;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.Tests
{

    /// <summary>
    /// The meter's systemd unit: the node's, told the meter's ports.
    /// </summary>
    [TestFixture]
    public class MeterSystemdUnitTests
    {

        #region TheModbusPortBelow1024_IsTheOneCapability()

        /// <summary>
        /// Port 802, the meter's by default, is below 1024: the unit gives the
        /// meter the capability to bind it, or the meter - a user of its own
        /// made by systemd - could not have it. The rest of the command line is
        /// what the unit starts it with.
        /// </summary>
        [Test]
        public void TheModbusPortBelow1024_IsTheOneCapability()
        {

            var unit = MeterSystemdUnit.Of([ "--any", "--systemd-unit", "--authorize-ssh-key", "root=/etc/modbustlsenergymeter/you.pub" ],
                                           IPPort.Parse(802),
                                           HTTPPort:  null,
                                           SSHPort:   null,
                                           NoSSH:     false,
                                           Program:   "/opt/modbustlsenergymeter/ModbusTLSEnergyMeterCLI");

            Assert.Multiple(() => {
                Assert.That(unit, Does.StartWith("# ModbusTLSEnergyMeter - the "));
                Assert.That(unit, Does.Contain("\nType=notify\n"));
                Assert.That(unit, Does.Contain("\nExecStart=/opt/modbustlsenergymeter/ModbusTLSEnergyMeterCLI --any --authorize-ssh-key root=/etc/modbustlsenergymeter/you.pub\n"));
                Assert.That(unit, Does.Contain("\nStateDirectory=modbustlsenergymeter\n"));
                Assert.That(unit, Does.Contain("\nLogsDirectory=modbustlsenergymeter\n"));
                Assert.That(unit, Does.Contain("\n# Port 802 is below 1024.\n"));
                Assert.That(unit, Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"));
                Assert.That(unit, Does.Contain($"on port {SSHSettings.DefaultPortFor(ModbusTLSEnergyMeter.DefaultHTTPPort)}"), "where the command line is");
            });

        }

        #endregion

        #region PortsAbove1024_NeedNoCapability()

        /// <summary>
        /// --port, --http-port and --ssh-port all above 1024: no capability at
        /// all; and --no-ssh says that there is no command line anywhere.
        /// </summary>
        [Test]
        public void PortsAbove1024_NeedNoCapability()
        {

            var unit   = MeterSystemdUnit.Of([ "--port", "8802", "--ssh-port", "2222" ],
                                             IPPort.Parse(8802),
                                             HTTPPort:  IPPort.Parse(8080),
                                             SSHPort:   IPPort.Parse(2222),
                                             NoSSH:     false);

            var noSSH  = MeterSystemdUnit.Of([ "--port", "8802", "--no-ssh" ],
                                             IPPort.Parse(8802),
                                             HTTPPort:  null,
                                             SSHPort:   null,
                                             NoSSH:     true);

            Assert.Multiple(() => {
                Assert.That(unit,  Does.Contain("\nCapabilityBoundingSet=\n"));
                Assert.That(unit,  Does.Not.Contain("AmbientCapabilities"));
                Assert.That(unit,  Does.Contain("on port 2222"));
                Assert.That(unit,  Does.Contain("\nExecStart=/opt/modbustlsenergymeter/"));
                Assert.That(noSSH, Does.Contain("--no-ssh was given"));
            });

        }

        #endregion


        #region AbsoluteDirectories_AreWritable_RelativeOnesNeedNothing()

        /// <summary>
        /// --data, --pki and --config's directory, where they are absolute,
        /// are written to by the meter and so made writable behind
        /// ProtectSystem=strict; relative ones are in the state directory and
        /// need nothing; and --config's directory is read as a path of the
        /// machine the unit is for.
        /// </summary>
        [Test]
        public void AbsoluteDirectories_AreWritable_RelativeOnesNeedNothing()
        {

            var unit = MeterSystemdUnit.Of([ "--data", "/srv/meter/data", "--pki", "pki2", "--config", "/etc/meter/meter.json" ],
                                           IPPort.Parse(802),
                                           HTTPPort:     null,
                                           SSHPort:      null,
                                           NoSSH:        false,
                                           Directories:  [ "/srv/meter/data", "pki2", MeterSystemdUnit.DirectoryOf("/etc/meter/meter.json") ]);

            Assert.Multiple(() => {
                Assert.That(unit, Does.Contain("\nReadWritePaths=/srv/meter/data\n"));
                Assert.That(unit, Does.Contain("\nReadWritePaths=/etc/meter\n"));
                Assert.That(unit, Does.Not.Contain("ReadWritePaths=pki2"));
                Assert.That(MeterSystemdUnit.DirectoryOf("meter.json"),  Is.Null);
                Assert.That(MeterSystemdUnit.DirectoryOf("/meter.json"), Is.EqualTo("/"));
                Assert.That(MeterSystemdUnit.DirectoryOf(null),          Is.Null);
            });

        }

        #endregion

    }

}
