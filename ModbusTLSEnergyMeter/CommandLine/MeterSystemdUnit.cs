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

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS.CommandLine
{

    /// <summary>
    /// The systemd unit of the meter: what --systemd-unit writes.
    /// </summary>
    /// <remarks>
    /// The node's unit, told the meter's ports: its command line is not the
    /// node's - --port is the Modbus/TLS port, 802 by default, the web
    /// interface's is --http-port - so the node's own reading of it would
    /// leave the one port below 1024 that the meter has by default without
    /// the capability to bind it, and the meter, a user of its own made by
    /// systemd, would fail at every start.
    /// </remarks>
    public static class MeterSystemdUnit
    {

        /// <summary>
        /// The directory of a file named on the command line, as a path of the
        /// machine the unit is for - '/' separates there, whatever this machine
        /// would say; null where it names none.
        /// </summary>
        /// <param name="File">A file named on the command line: --config's.</param>
        public static String? DirectoryOf(String? File)

            => File?.LastIndexOf('/') is Int32 at && at >= 0
                   ? at == 0 ? "/" : File[..at]
                   : null;


        /// <summary>
        /// What -h calls the program, and so what the unit and its directories
        /// are called, in lower case: modbustlsenergymeter.service,
        /// /var/lib/modbustlsenergymeter and /var/log/modbustlsenergymeter.
        /// </summary>
        public const String ProgramName = "ModbusTLSEnergyMeter";

        /// <summary>
        /// The switch that writes the unit instead of starting the meter.
        /// </summary>
        public const String Switch        = "--systemd-unit";

        /// <summary>
        /// The switch that writes the .socket unit beside it instead of
        /// starting the meter: its ports, held by systemd (socket activation).
        /// </summary>
        public const String SocketSwitch  = "--systemd-socket";

        /// <summary>
        /// The meter as the unit knows a node: its program, its kind and its
        /// web interface's port.
        /// </summary>
        public static NodeUsage Usage { get; }

            = new (ProgramName,
                   ModbusTLSEnergyMeter.MeterKind,
                   ModbusTLSEnergyMeter.DefaultHTTPPort,
                   "libs/ModbusTLSEnergyMeter/ModbusTLSEnergyMeter/Frontend");


        /// <summary>
        /// The unit of the meter started with the given command line.
        /// </summary>
        /// <param name="Arguments">The command line --systemd-unit was given in; the unit starts the meter with the rest of it.</param>
        /// <param name="ModbusPort">The Modbus/TLS port (--port).</param>
        /// <param name="HTTPPort">The web interface's port (--http-port); its default where null.</param>
        /// <param name="SSHPort">The port of the command line over SSH (--ssh-port); the one beside the web interface's where null.</param>
        /// <param name="NoSSH">Whether SSH is switched off (--no-ssh).</param>
        /// <param name="Directories">What --data, --pki and --config name, where given: the meter writes there, and one given as an absolute path is made writable behind ProtectSystem=strict.</param>
        /// <param name="Program">The published program the unit starts; /opt/modbustlsenergymeter/ and the name of the program's assembly by default - cloud.charging.open.EnergyMeters.ModbusTLS.CLI.</param>
        public static String Of(IEnumerable<String>     Arguments,
                                IPPort                  ModbusPort,
                                IPPort?                 HTTPPort,
                                IPPort?                 SSHPort,
                                Boolean                 NoSSH,
                                IEnumerable<String?>?   Directories  = null,
                                String?                 Program      = null)
        {

            var httpPort  = HTTPPort ?? ModbusTLSEnergyMeter.DefaultHTTPPort;
            var sshPort   = NoSSH ? null : SSHPort ?? SSHSettings.DefaultPortFor(httpPort);

            return SystemdUnit.Of(Usage,
                                  Arguments.Where(argument => argument != Switch && argument != SocketSwitch),
                                  [ ModbusPort, httpPort, sshPort ],
                                  sshPort,
                                  Program,
                                  Directories);

        }


        /// <summary>
        /// The .socket unit of the meter started with the given ports: what
        /// --systemd-socket writes. systemd holds them - Modbus/TLS, the web
        /// interface and SSH - and hands them over when it starts the meter.
        /// </summary>
        /// <remarks>
        /// Where the meter listens: on 127.0.0.1, or on every address of IPv4
        /// and IPv6 with --any. With --listen, Modbus/TLS on that address alone
        /// and the web interface and SSH on 127.0.0.1, as the meter has them.
        /// </remarks>
        /// <param name="ModbusPort">The Modbus/TLS port (--port).</param>
        /// <param name="HTTPPort">The web interface's port (--http-port); its default where null.</param>
        /// <param name="SSHPort">The port of the command line over SSH (--ssh-port); the one beside the web interface's where null.</param>
        /// <param name="NoSSH">Whether SSH is switched off (--no-ssh).</param>
        /// <param name="AnyAddress">Whether the meter listens on every address (--any).</param>
        /// <param name="ListenAddress">The one address of Modbus/TLS (--listen), where given.</param>
        /// <param name="MeterReaders">The "webSocketServer" section of the meter's configuration file, where it has one: the port of what reads the meter, held as well where the section switches it on.</param>
        public static String SocketOf(IPPort                       ModbusPort,
                                      IPPort?                      HTTPPort,
                                      IPPort?                      SSHPort,
                                      Boolean                      NoSSH,
                                      Boolean                      AnyAddress,
                                      System.Net.IPAddress?        ListenAddress  = null,
                                      MessageServerConfiguration?  MeterReaders   = null)
        {

            var httpPort  = HTTPPort ?? ModbusTLSEnergyMeter.DefaultHTTPPort;
            var sshPort   = NoSSH ? null : SSHPort ?? SSHSettings.DefaultPortFor(httpPort);

            // --listen: Modbus/TLS where it says, and only there.
            var modbusOn  = ListenAddress is null || AnyAddress
                                ? null
                                : ListenAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                                      ? $"ListenStream=[{ListenAddress}]:{ModbusPort}"
                                      : $"ListenStream={ListenAddress}:{ModbusPort}";

            var readersOn = MeterReadersListenOf(MeterReaders);

            return SystemdUnit.SocketOf(Usage,
                                        [ modbusOn is null ? ModbusPort : null, httpPort, sshPort ],
                                        AnyAddress,
                                        [ .. modbusOn  is null ? Array.Empty<String>() : [ modbusOn ],
                                          .. readersOn is null ? Array.Empty<String>() : [ ReadersComment, readersOn ] ]);

        }


        /// <summary>
        /// The configuration file of the meter the unit starts: the one --config
        /// names, or the one in the state directory systemd makes for it,
        /// /var/lib/modbustlsenergymeter/configuration.json - as a path of the
        /// machine the unit is for.
        /// </summary>
        /// <param name="ConfigFile">What --config names, where given.</param>
        public static String ConfigFileOf(String? ConfigFile)

            => ConfigFile
                   ?? $"/var/lib/{SystemdUnit.NameOf(Usage)}/{WWCPConfigFile.DefaultFileName}";


        /// <summary>
        /// The line of the .socket unit that says the port of what reads the
        /// meter, above the port's own line.
        /// </summary>
        public const String ReadersComment = $"# what reads the meter: the \"{MessageServerConfiguration.DefaultSectionName}\" of its configuration file";


        /// <summary>
        /// The ListenStream= of the WebSocket server of what reads the meter,
        /// as its section has it: its port - 2357 where it names none - on its
        /// address, 0.0.0.0 where it names none, as the meter binds it; null
        /// where there is no section or it does not switch the server on.
        /// </summary>
        /// <remarks>
        /// HTTP/3 on the UDP port of the same number is not among them: the
        /// meter opens that itself.
        /// </remarks>
        /// <param name="MeterReaders">The "webSocketServer" section of the configuration file.</param>
        public static String? MeterReadersListenOf(MessageServerConfiguration? MeterReaders)
        {

            if (MeterReaders?.IsEnabled != true)
                return null;

            var effective  = MeterReaders.Effective(ModbusTLSEnergyMeter.MeterReaderServerDefaultTCPPort);
            var address    = effective.Address!.Value.ToDotNet();
            var port       = effective.TCPPort!.Value;

            return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                       ? $"ListenStream=[{address}]:{port}"
                       : $"ListenStream={address}:{port}";

        }

    }

}
