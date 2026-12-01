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
        public const String Switch      = "--systemd-unit";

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
        /// <param name="Program">The published program the unit starts; /opt/modbustlsenergymeter/ModbusTLSEnergyMeterCLI by default.</param>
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
                                  Arguments.Where(argument => argument != Switch),
                                  [ ModbusPort, httpPort, sshPort ],
                                  sshPort,
                                  Program,
                                  Directories);

        }

    }

}
