contract HostileTrap {
    uint64 public v;
    constructor() { v = 7; }
    function alwaysRevert() external {
        v = 999;
        require(false, "chaos_intentional_revert");
    }
    function divZero(uint64 a) external returns (uint64) {
        v = 888;
        uint64 z = 0;
        return a / z;
    }
}
