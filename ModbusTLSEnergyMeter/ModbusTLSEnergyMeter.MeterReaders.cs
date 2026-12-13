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
using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Modbus;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.EnergyMeters.ModbusTLS.Certificates;
using cloud.charging.open.EnergyMeters.ModbusTLS.MeterReaders;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS
{

    /// <summary>
    /// What reads this meter over Modbus without Modbus/TLS: a charging station
    /// or a local controller that connects over a WebSocket of the subprotocol
    /// "modbus", on a port of its own, or over the SSH subsystem
    /// "modbus@open.charging.cloud" of the node's SSH server.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>What connects is written down as a connection</b> of the type
    /// "MeterReader", one the other end makes, in the store of connections
    /// beside the configuration file. Nothing that is not written down gets in,
    /// whatever it signs in with.
    /// </para>
    /// <para>
    /// <b>Who signs in is decided as at the station port of a node of OCPP</b>,
    /// by the same checks (<see cref="WebSocketSignIns"/>) and the same kind of
    /// logins (<see cref="WebSocketLogins"/>): a password, a one-time password,
    /// a TLS client certificate of a chain this meter accepts or the key pin of
    /// one - and over SSH a password, a one-time password bound to the session
    /// or an SSH key.
    /// </para>
    /// <para>
    /// <b>What it may do is the SunSpec role of the group of its login</b>: four
    /// login groups are there from the first start, named after the four roles
    /// Modbus/TLS knows - see <see cref="SunSpecLoginGroups"/>. A login in any
    /// other group has no role, and is answered with exception 01 to everything,
    /// as a certificate without a role is. Asked at every request, so that a
    /// login put into another group has the role of that one at its next
    /// request. The decision itself is the Modbus/TLS frontend's: the same
    /// policy, the same backends, the same log.
    /// </para>
    /// <para>
    /// <b>The port, the logins and the door are WWCP_Node's stream server</b>
    /// (<see cref="StreamServer"/>): the meter only says what Modbus is - its
    /// subprotocol, its SSH subsystem - and is handed each connection as the
    /// stream of Modbus frames it is, beside Modbus/TCP and Modbus/TLS. Which
    /// transport it came over is nothing to the meter.
    /// </para>
    /// </remarks>
    public partial class ModbusTLSEnergyMeter
    {

        #region Data

        /// <summary>
        /// What Modbus over SSH is called in what the SSH server says.
        /// </summary>
        public const String ModbusOverSSHLabel = "Modbus";

        /// <summary>
        /// The TCP port the WebSocket server of Modbus listens on, where the
        /// section "webSocketServer" names none.
        /// </summary>
        public static readonly IPPort                MeterReaderServerDefaultTCPPort = IPPort.Parse(2357);

        /// <summary>
        /// What the door of the WebSocket port calls the port and who comes to it.
        /// </summary>
        public static readonly WebSocketSignInWords  MeterReaderWords       = new () {
                                                                                  Port         = "the WebSocket port of Modbus",
                                                                                  Who          = "What reads this meter",
                                                                                  PinnedLogin  = "what reads this meter",
                                                                                  Realm        = "Modbus",
                                                                                  Tags         = [ "modbus", "reader" ],
                                                                                  InboundTags  = [ "modbus", "reader" ]
                                                                              };

        private StreamServer readers = default!;

        #endregion

        #region Properties

        /// <summary>
        /// The server of what reads this meter over a WebSocket or over SSH:
        /// its port, logins, accepted chains and door.
        /// Hides <see cref="WWCPNode.MeterReaders"/>, which holds meters a node
        /// reads as a client rather than the server that serves this meter.
        /// </summary>
        public new StreamServer                MeterReaders
            => readers;

        /// <summary>
        /// Which charging stations and local controllers may sign in, with what,
        /// and - by their group - as which SunSpec role.
        /// </summary>
        public WebSocketLogins                 WebSocketLogins
            => readers.Logins;

        /// <summary>
        /// Which chains the certificate of what connects over the WebSocket port
        /// of Modbus may lead to.
        /// </summary>
        /// <remarks>
        /// Not the client roots of Modbus/TLS: a certificate there says who it is
        /// and its role, and one here says who it is - its role is its login's.
        /// </remarks>
        public ClientTrustStore                ClientTrust
            => readers.ClientTrust;

        /// <summary>
        /// Who comes in at the WebSocket port of Modbus: the sign-in checks of its door.
        /// </summary>
        public WebSocketSignIns                MeterReaderSignIns
            => readers.SignIns;

        /// <summary>
        /// What the WebSocket port of Modbus presents, out of the node's store:
        /// the listener "websocket".
        /// </summary>
        public ListenerCertificate             MeterReaderCertificate
            => readers.ServerCertificate;

        /// <summary>
        /// What the WebSocket server of Modbus is configured as, with every
        /// field filled in.
        /// </summary>
        public MessageServerConfiguration      MeterReaderSettings
            => readers.Settings;

        /// <summary>
        /// The WebSocket server of Modbus.
        /// </summary>
        public StreamWebSocketServer           MeterReaderServer
            => readers.Server;

        /// <summary>
        /// Whether the WebSocket server of Modbus is listening right now.
        /// </summary>
        public Boolean                         MeterReaderServerRunning
            => readers.Running;

        /// <summary>
        /// Whether the WebSocket port of Modbus speaks TLS, as decided when it started.
        /// </summary>
        public Boolean                         MeterReaderServerTLS
            => readers.TLS;

        /// <summary>
        /// Whether Modbus is served over SSH right now.
        /// </summary>
        public Boolean                         ModbusOverSSHServed
            => readers.OverSSHServed;

        /// <summary>
        /// The logins in over Modbus now, over a WebSocket or over SSH.
        /// </summary>
        public IReadOnlyList<String>           MeterReadersIn
            => [.. backends.Connections.Where(connection => connection.Login is not null).Select(connection => connection.Login!).Distinct()];

        #endregion


        #region SunSpecRoleOf(Login)

        /// <summary>
        /// The SunSpec role the given login has now: the one of its group, where
        /// that is one of the role groups - see <see cref="SunSpecLoginGroups"/> -,
        /// and none otherwise: none, too, while the login or its group is switched off.
        /// </summary>
        /// <param name="Login">A WebSocket login of this meter.</param>
        public String? SunSpecRoleOf(User_Id Login)

            => WebSocketLogins.TryGet(Login, out var login) && login is not null && login.Enabled &&
               WebSocketLogins.GetGroup(login.GroupId)?.Enabled == true
                   ? SunSpecLoginGroups.RoleOf(login.GroupId)
                   : null;

        #endregion

        #region TryAddMeterReaderSSHKey(Login, Line, Label, GroupId, Description, CreatedBy, out Key, out Error, out NotSaved)

        /// <summary>
        /// Give what reads this meter an SSH key for Modbus over SSH - adding its
        /// login where it is not listed yet.
        /// </summary>
        /// <remarks>
        /// Refused where an account of this meter has the name: both would sign
        /// in to the same SSH server under it, and a name that is both is let in
        /// as neither.
        /// </remarks>
        /// <param name="Login">The login it signs in to SSH as.</param>
        /// <param name="Line">Its public key, as one line of an authorized_keys file.</param>
        /// <param name="Label">What the key is called, if anything.</param>
        /// <param name="GroupId">The group - the role - it should belong to, or null for the one it is in already.</param>
        /// <param name="Description">What reads this meter - in as many languages as it is said in.</param>
        /// <param name="CreatedBy">Who added the key, if anybody said.</param>
        /// <param name="Key">The key, as it was added.</param>
        /// <param name="Error">Why it was refused.</param>
        /// <param name="NotSaved">True where the file could not be written.</param>
        public Boolean TryAddMeterReaderSSHKey(User_Id                               Login,
                                               String?                               Line,
                                               String?                               Label,
                                               String?                               GroupId,
                                               I18NString?                           Description,
                                               String?                               CreatedBy,
                                               [NotNullWhen(true)]  out UserSSHKey?  Key,
                                               [NotNullWhen(false)] out String?      Error,
                                               out Boolean                           NotSaved)

            => readers.TryAddSSHKey(Login, Line, Label, GroupId, Description, CreatedBy, out Key, out Error, out NotSaved);

        #endregion


        #region (private) BuildMeterReaderServer()

        /// <summary>
        /// The connections of what reads this meter over Modbus without
        /// Modbus/TLS, and the stream server it connects to. Nothing listens
        /// yet: the node starts it, before OnListening.
        /// </summary>
        private void BuildMeterReaderServer()
        {

            #region The connections: what reads this meter, over Modbus only

            // What reads this meter, and nothing else: it connects, and this
            // meter connects to nothing. The SSH key is what every node that
            // keeps connections has, though this one makes none - the page of
            // the connections names it.
            UseConnections(
                new ConnectionRules {
                    Types                  = [ ConnectionType.MeterReader ],
                    Outbound               = false,
                    NamesTheNodeItLeadsTo  = false
                },
                $"meter@{Environment.MachineName}",
                "modbus"
            );

            #endregion

            #region The stream server: Modbus over a WebSocket or over SSH

            readers = AddStreamServer(
                          new StreamServerProtocol(
                              Name:          ModbusOverSSHLabel,
                              Version:       ProtocolVersion.Modbus,
                              Subprotocols:  [ ModbusWireNames.Subprotocol ],
                              SshSubsystem:  ModbusWireNames.SshSubsystem,
                              Serve:         ServeModbus
                          ),
                          new MessageServerSetup(
                              Configuration:   ReadTheMeterReaderServer(),
                              DefaultTCPPort:  MeterReaderServerDefaultTCPPort,
                              Listener:        MeterListeners.WebSocket,
                              LoginNoun:       "meter reader",
                              Words:           MeterReaderWords,
                              LogTags:         [ "modbus", "reader" ]
                          )
                      );

            #endregion

            #region The four groups of the roles, there from the first start

            foreach (var problem in SunSpecLoginGroups.EnsureIn(WebSocketLogins))
                Log.Error(problem, "modbus", "reader", "auth");

            WebSocketLogins.OnChanged += () => {

                // A group of a role is refused at the JSON API (WhyGroupStays);
                // one removed another way is made again at once: the four
                // roles are what a login is put into to read this meter at all.
                if (SunSpecRoles.AllMandatory.Any(role => WebSocketLogins.GetGroup(SunSpecLoginGroups.GroupOf(role)) is null))
                {

                    Log.Notice("A login group of a SunSpec role was removed, and is made again: the four roles are always there.", "modbus", "reader", "auth");

                    foreach (var problem in SunSpecLoginGroups.EnsureIn(WebSocketLogins))
                        Log.Error(problem, "modbus", "reader", "auth");

                }

            };

            #endregion

        }

        #endregion

        #region (private) ReadTheMeterReaderServer()

        /// <summary>
        /// The "webSocketServer" section of the configuration file, as it is when
        /// the meter starts.
        /// </summary>
        /// <exception cref="InvalidOperationException">When the section says something this meter cannot do.</exception>
        private MessageServerConfiguration? ReadTheMeterReaderServer()
        {

            // A file that cannot be read is said where the rest of the
            // configuration is read; the server is then what no section makes it.
            if (!ConfigFile.TryLoadDocument(out _, out _))
                return null;

            if (!TryReadMeterReaderServer(ConfigFile, out var configuration, out var error))
                throw new InvalidOperationException(error);

            return configuration;

        }

        #endregion

        #region (static) TryReadMeterReaderServer(ConfigFile, out Configuration, out Error)

        /// <summary>
        /// The "webSocketServer" section of the given configuration file: the
        /// WebSocket server of what reads the meter - null where the file or
        /// the section is not there. --systemd-socket reads it as the meter
        /// does when it starts, so that systemd holds its port as well.
        /// </summary>
        /// <param name="ConfigFile">The configuration file.</param>
        /// <param name="Configuration">The section, where there is one.</param>
        /// <param name="Error">Why the file or the section is not one the meter can start with.</param>
        public static Boolean TryReadMeterReaderServer(WWCPConfigFile                    ConfigFile,
                                                       out MessageServerConfiguration?  Configuration,
                                                       [NotNullWhen(false)] out String?  Error)
        {

            Configuration  = null;
            Error          = null;

            if (!ConfigFile.TryLoadDocument(out var document, out Error))
                return false;

            if (document[MessageServerConfiguration.DefaultSectionName] is not JToken section ||
                section.Type == JTokenType.Null)
                return true;

            if (section is not JObject json)
            {
                Error = $"'{ConfigFile.Path}': '{MessageServerConfiguration.DefaultSectionName}' must be an object: the WebSocket server of Modbus.";
                return false;
            }

            if (!MessageServerConfiguration.TryParse(json, MessageServerConfiguration.DefaultSectionName, out var configuration, out var error))
            {
                Error = $"'{ConfigFile.Path}': {error}";
                return false;
            }

            Configuration = configuration;
            return true;

        }

        #endregion

        #region (private) ServeModbus(Connection, CancellationToken)

        /// <summary>
        /// Serve Modbus over the stream of what came in, by the role of its
        /// login at every request: the Modbus/TLS frontend decides, with the
        /// same policy, the same backends and the same log.
        /// </summary>
        private Task ServeModbus(StreamConnection   Connection,
                                 CancellationToken  CancellationToken)
        {

            Log.Info($"'{Connection.Login}' reads this {NodeNoun} over {Connection.Transport}, as {SunSpecRoleOf(Connection.Login) ?? "no SunSpec role - every request is refused"}.",
                     "modbus", "reader", "connections");

            return frontend.ServeAsync(
                       Connection.Stream,
                       () => SunSpecRoleOf(Connection.Login),
                       Connection.Peer,
                       Connection.Transport,
                       Connection.Login.ToString(),
                       CancellationToken
                   );

        }

        #endregion

    }

}
