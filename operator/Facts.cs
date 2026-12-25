using System;

namespace VmHand.Operator {
    // Fixed range of exit codes only. No display names, output streams or snapshot descriptions.
    internal static class Facts {
        internal static int Encode(int power,int tools,int count) {
            LocalStore.Check(count>=0 && count<=128);
            int stable=power & ~0x40;
            int p=stable==8 ? 1 : stable==2 ? 2 : stable==32 ? 3 : 0;
            int t=tools==2 ? 1 : tools==4 ? 2 : 0;
            return 0x56480000 | (p<<10) | (t<<8) | count;
        }
    }
}
