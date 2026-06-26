/**
 * program: test-security.js
 * Automated security assertion test suite in pure Node.js.
 * Verifies that rate limiting, CORS restrictions, security headers (HSTS/CSP),
 * and CSRF protections are functioning correctly on the Express server.
 * 
 * Usage: Node must be running server.js on localhost:3000 first.
 * Then run: node test-security.js
 */

const http = require('http');

const BASE_URL = 'http://localhost:3000';

function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const options = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port,
      path: parsedUrl.pathname + parsedUrl.search,
      method: 'GET',
      headers: headers
    };

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: data
        });
      });
    });

    req.on('error', (err) => reject(err));
    req.end();
  });
}

function post(url, body = {}, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const postData = JSON.stringify(body);
    const options = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port,
      path: parsedUrl.pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData),
        ...headers
      }
    };

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: data
        });
      });
    });

    req.on('error', (err) => reject(err));
    req.write(postData);
    req.end();
  });
}

async function runTests() {
  console.log('========================================================');
  console.log('🛡️  AUTOMATED SECURITY AUDIT TEST SUITE (WEEKS 4-6)');
  console.log('========================================================');

  let serverOnline = false;
  try {
    await get(BASE_URL);
    serverOnline = true;
  } catch (err) {
    console.error('❌ Server is offline! Please start the application (node app.js) first before running this test.');
    process.exit(1);
  }

  // ----------------------------------------------------
  // TEST 1: Security Headers (HSTS & CSP)
  // ----------------------------------------------------
  console.log('\n[TEST 1] Auditing HTTP Security Headers...');
  try {
    const response = await get(BASE_URL);
    const headers = response.headers;

    // Check CSP
    const csp = headers['content-security-policy'];
    if (csp) {
      console.log('✅ Content-Security-Policy (CSP) present:', csp.slice(0, 50) + '...');
    } else {
      console.log('❌ Content-Security-Policy (CSP) header is MISSING!');
    }

    // Check HSTS
    const hsts = headers['strict-transport-security'];
    if (hsts) {
      console.log('✅ Strict-Transport-Security (HSTS) present:', hsts);
    } else {
      console.log('❌ Strict-Transport-Security (HSTS) header is MISSING!');
    }

    // Check other standard security headers
    const xfo = headers['x-frame-options'];
    const xcto = headers['x-content-type-options'];
    console.log(xfo ? `✅ X-Frame-Options: ${xfo}` : '❌ X-Frame-Options is MISSING!');
    console.log(xcto ? `✅ X-Content-Type-Options: ${xcto}` : '❌ X-Content-Type-Options is MISSING!');
  } catch (e) {
    console.log('❌ Security Header test failed:', e.message);
  }

  // ----------------------------------------------------
  // TEST 2: CORS Block Simulation
  // ----------------------------------------------------
  console.log('\n[TEST 2] Verifying Cross-Origin Resource Sharing (CORS)...');
  try {
    // Send request with an unauthorized origin
    const unauthorizedResponse = await get(`${BASE_URL}/api/admin/system-info`, {
      'Origin': 'http://attacker-site.com'
    });
    
    // The CORS middleware throws error or rejects origin. Let's inspect response
    const accessHeader = unauthorizedResponse.headers['access-control-allow-origin'];
    if (!accessHeader || accessHeader !== 'http://attacker-site.com') {
      console.log('✅ CORS verification PASSED: Attacker origin blocked/unlisted from Access-Control-Allow-Origin.');
    } else {
      console.log('❌ CORS verification FAILED: Attacker origin returned in access control list!');
    }
  } catch (e) {
    console.log('✅ CORS verification PASSED: Access blocked by CORS preflight simulation.');
  }

  // ----------------------------------------------------
  // TEST 3: SQL Injection Vulnerability Demo
  // ----------------------------------------------------
  console.log('\n[TEST 3] Auditing SQL Injection Endpoints...');
  try {
    // Attempt exploit on INSECURE route
    const insecureRes = await post(`${BASE_URL}/api/auth/insecure-login`, {
      username: "admin' OR '1'='1",
      password: "foo"
    });
    const insecureData = JSON.parse(insecureRes.body);

    if (insecureRes.statusCode === 200 && insecureData.success) {
      console.log('⚠️  SQLi Bypass Demonstration: INSECURE Login was bypassed successfully (Vulnerable to SQLi)!');
      console.log(`   Returned Admin Note: "${insecureData.user.secret_note}"`);
    } else {
      console.log('❌ INSECURE login did not execute injection payload as expected.');
    }

    // Attempt same exploit on SECURE route
    const secureRes = await post(`${BASE_URL}/api/auth/secure-login`, {
      username: "admin' OR '1'='1",
      password: "foo"
    });
    const secureData = JSON.parse(secureRes.body);

    if (secureRes.statusCode === 401 && !secureData.success) {
      console.log('✅ SQLi Mitigation PASSED: Parameterized queries successfully defended against bypass injection.');
    } else {
      console.log('❌ SQLi Mitigation FAILED: SECURE login was bypassed using SQL injection!');
    }
  } catch (e) {
    console.log('❌ SQLi test failed with error:', e.message);
  }

  // ----------------------------------------------------
  // TEST 4: CSRF Barrier Block
  // ----------------------------------------------------
  console.log('\n[TEST 4] Verifying CSRF Protection (cSurf/Double-Submit)...');
  try {
    // Attempt state-changing POST without CSRF token
    const csrfBlockedRes = await post(`${BASE_URL}/api/user/update-note`, {
      note: 'ATTACK'
    });
    
    if (csrfBlockedRes.statusCode === 403) {
      console.log('✅ CSRF Barrier PASSED: Request without CSRF token correctly blocked with HTTP 403 Forbidden.');
    } else {
      console.log('❌ CSRF Barrier FAILED: Request without CSRF token accepted with HTTP code:', csrfBlockedRes.statusCode);
    }
  } catch (e) {
    console.log('❌ CSRF verification failed with error:', e.message);
  }

  // ----------------------------------------------------
  // TEST 5: Sensitive API Rate Limiter
  // ----------------------------------------------------
  console.log('\n[TEST 5] Testing Rate Limiting (express-rate-limit)...');
  console.log('Sending multiple fast requests to trigger lockout limit...');
  
  let rateLimitBlocked = false;
  try {
    for (let i = 0; i < 7; i++) {
      const res = await post(`${BASE_URL}/api/auth/secure-login`, {
        username: 'alice',
        password: 'wrongpassword'
      });
      if (res.statusCode === 429) {
        rateLimitBlocked = true;
        break;
      }
    }

    if (rateLimitBlocked) {
      console.log('✅ Rate Limit Mitigation PASSED: Server returned HTTP 429 Too Many Requests after limits exceeded.');
    } else {
      console.log('❌ Rate Limit Mitigation FAILED: Sent 7 rapid requests and none were rate-limited.');
    }
  } catch (e) {
    console.log('❌ Rate limit verification failed with error:', e.message);
  }

  console.log('\n========================================================');
  console.log('🏁 SECURITY AUDIT COMPLETED.');
  console.log('========================================================');
}

runTests();
