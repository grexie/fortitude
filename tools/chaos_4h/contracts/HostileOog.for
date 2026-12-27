contract HostileOog {
    uint64 public x;
    constructor() { x = 0; }
    function burnFuel(uint64 iters) external returns (uint64) {
        uint64 i = 0;
        uint64 acc = 0;
        while (i < iters) {
            acc = acc + i;
            i = i + 1;
        }
        x = acc;
        return acc;
    }
}
