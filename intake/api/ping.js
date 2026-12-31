/* 버셀 예약 작업(하루 한 번)이 부르는 주소. 실제 일은 sync.js의 act=ping이 한다. */
const handler = require('./sync.js');
module.exports = (req, res) => { req.url = '/api/sync?act=ping'; return handler(req, res) };
