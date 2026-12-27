contract ChaosCounter {
    uint64 public count;
    event Incremented(uint64 indexed newValue);

    constructor() {
        count = 1;
    }

    function increment(uint64 delta) external returns (uint64) {
        count = count + delta;
        emit Incremented(count);
        return count;
    }

    function get() external view returns (uint64) {
        return count;
    }
}
