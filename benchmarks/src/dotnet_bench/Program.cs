using System;

namespace WinArchDotNetBench
{
    public interface ITokenValidator
    {
        uint ComputeChecksum(string input);
        bool VerifyRule(int level, uint value);
    }

    public class LicenseEngine : ITokenValidator
    {
        private readonly uint _salt;
        public LicenseEngine(uint salt) { _salt = salt; }

        public uint ComputeChecksum(string input)
        {
            uint acc = _salt;
            foreach (char c in input)
                acc = (acc * 33u) ^ (uint)c;
            return acc;
        }

        public bool VerifyRule(int level, uint value)
        {
            switch (level)
            {
                case 1: return (value & 0xFFu) == 0x5Au;
                case 2: return (value % 17u) == 3u;
                default: return value != 0u;
            }
        }
    }

    public static class Program
    {
        public static int Main(string[] args)
        {
            LicenseEngine eng = new LicenseEngine(0x1337u);
            uint h = eng.ComputeChecksum("WINARCH_DOTNET_31");
            Console.WriteLine("DOTNET_BENCH=" + h + ":" + eng.VerifyRule(2, h));
            return 0;
        }
    }
}
