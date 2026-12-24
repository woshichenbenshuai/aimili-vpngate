function classify(s) {
    s.on('upstream', function (data, flags) {
        if (!data.length) return;
        if (data[0] === 5) {
            s.variables.aimili_destination = '127.0.0.1:18445';
        }
        s.done();
    });
}
export default {classify};
