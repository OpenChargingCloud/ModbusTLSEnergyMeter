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

using System.Globalization;
using System.Text;

#endregion

namespace cloud.charging.open.EnergyMeters.ModbusTLS
{

    /// <summary>
    /// Shared SunSpec register decoding helpers used by the HTTP API and the CLI self-test.
    /// </summary>
    public static class SunSpecRegisterDecoder
    {

        /// <summary>
        /// A SunSpec string: ASCII, two characters per register, padded with NUL or spaces.
        /// </summary>
        public static String Text(UInt16[]  Registers,
                                  UInt16    Offset,
                                  Int32     Length)
        {

            var bytes = new Byte[Length * 2];

            for (var i = 0; i < Length; i++)
            {
                bytes[2 * i]     = (Byte) (Registers[Offset + i] >> 8);
                bytes[2 * i + 1] = (Byte) (Registers[Offset + i] & 0xFF);
            }

            return Encoding.ASCII.GetString(bytes).TrimEnd('\0', ' ');

        }

        /// <summary>
        /// Combine two consecutive big-endian 16-bit SunSpec registers into an unsigned 32-bit value.
        /// </summary>
        public static UInt32 UInt32At(UInt16[]  Registers,
                                      UInt16    Offset)

            => ((UInt32) Registers[Offset] << 16) | Registers[Offset + 1];

        /// <summary>
        /// A SunSpec value and its decimal scale factor, rounded to the scale factor's precision.
        /// </summary>
        public static Double Scaled(Int64  Value,
                                    Int16  ScaleFactor)

            => Math.Round(Value * Math.Pow(10, ScaleFactor), Math.Max(0, -ScaleFactor));

        /// <summary>
        /// Format a SunSpec value and its decimal scale factor with a unit using the invariant culture.
        /// </summary>
        public static String FormatScaled(Int64   Value,
                                          Int16   ScaleFactor,
                                          String  Unit)
        {

            var scaled   = Value * Math.Pow(10, ScaleFactor);
            var decimals = Math.Max(0, -ScaleFactor);

            return $"{scaled.ToString($"F{decimals}", CultureInfo.InvariantCulture)} {Unit}";

        }

    }

}
