Web Log Analysis & Threat Hunting with Splunk
Splunk Enterprise | SPL | SOC Analyst Lab
About this project
I built this lab to practise investigating web server logs in Splunk the way a SOC analyst would—starting from raw log validation, establishing a baseline, and separating potential security activity from regular application errors.

Looking through the logs, three issues stood out: heavy duplicate indexing, one client showing signs of automated scanning, and a broken /checkout endpoint on one of the web servers.
Finding	Summary
Duplicate records	80% of indexed events were extra copies
Suspicious client (45.155.205.99)	150 requests total, 96% returning HTTP 404
Checkout issue (thc-web02)	52.81% HTTP 500 error rate on /checkout


Lab setup
Detail	Value
Tool	Splunk Enterprise
Index	tch-web
Log file	thc_web.ndjson
Sourcetype used	_json
Web servers	thc-web01, thc-web02
Time range	All time

Note: This was an offline lab using saved web logs, not a live production incident.

1. Checking log ingestion
Before hunting for anomalies, I checked if the dataset was indexed cleanly. Splunk showed 14,350 events, even though the source file was supposed to contain 2,870 records.
index="tch-web"
| stats count by sourcetype
| sort - count


Screenshot: Event counts by sourcetype

screenshots/01_sourcetype_counts.png

Two of the sourcetype names looked nearly identical. I wrapped them in brackets and checked their string lengths to see what was different:
index="tch-web"
| eval visible_sourcetype="[" . sourcetype . "]"
| eval sourcetype_length=len(sourcetype)
| stats count by visible_sourcetype sourcetype_length source
| sort - count


Screenshot: Checking sourcetype names

screenshots/02_sourcetype_validation.png
Sourcetype	Events
_json	8,610
tch -web	2,870
tch-web	2,870

One sourcetype had a stray space in its name, and all three came from thc_web.ndjson—meaning the file had been ingested multiple times.

2. Deduplicating the search baseline
Next, I used dc(_raw) to compare total indexed events against distinct raw records—first inside _json, then across the whole index.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| stats count as total_events dc(_raw) as unique_raw_events
| eval duplicate_events=total_events-unique_raw_events


Screenshot: Duplicates within JSON

screenshots/03_json_duplicates.png
index="tch-web" source="thc_web.ndjson"
| stats count as total_events dc(_raw) as unique_events
| eval duplicate_events=total_events-unique_events
| eval duplicate_percentage=round((duplicate_events/total_events)*100,2)


Screenshot: Overall duplicate count

screenshots/04_overall_duplicates.png
Scope	Total	Distinct	Extra copies
_json	8,610	2,870	5,740
All sourcetypes	14,350	2,870	11,480

80% of the indexed events were duplicates. To keep the rest of my counts accurate, I filtered to sourcetype="_json" and added dedup _raw to every search.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| stats count as clean_events


Screenshot: Deduplicated baseline

screenshots/05_clean_baseline.png

That brought the dataset down to the expected 2,870 unique events. (dedup only cleans the search results—it doesn't fix the underlying input config or delete stored duplicates.)

3. HTTP status baseline
With clean numbers, I broke down the traffic by HTTP status code to see what normal looked like in this dataset.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| fillnull value="Missing" status
| stats count as total_requests by status
| eventstats sum(total_requests) as total
| eval percentage=round((total_requests/total)*100,2)
| table status total_requests percentage
| sort - total_requests


Screenshot: HTTP status distribution

screenshots/06_http_status_baseline.png
Status	Meaning	Requests	Percentage
200	OK	2,238	77.98%
404	Not found	310	10.80%
500	Internal server error	194	6.76%
301	Permanent redirect	128	4.46%

Most traffic returned 200 OK, so I started by checking who was generating the 310 404 responses.

4. Investigating suspicious traffic
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search status=404
| stats count as failed_requests by client_ip
| sort - failed_requests
| head 10


Screenshot: Clients with the most 404 responses

screenshots/07_top_404_clients.png

One IP—45.155.205.99—caused 144 out of the 310 404 errors (46.45%). The next highest client only had 7.

I pulled all activity from 45.155.205.99 to see its full breakdown:
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search client_ip="45.155.205.99"
| stats count as total_requests by status
| sort - total_requests


Screenshot: Client response codes

screenshots/08_client_status_analysis.png
Total requests	HTTP 404	HTTP 200
150	144 (96%)	6 (4%)

A high 404 rate alone isn't enough to call something an attack, so I checked which URIs the client was hitting and how those requests behaved.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search client_ip="45.155.205.99"
| stats count as requests by uri status
| sort - requests


Screenshot: Requested resources and response codes

screenshots/09_client_uri_analysis.png

It requested seven distinct URIs, including admin and configuration paths. Since six requests actually returned 200 OK, I inspected those events directly.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search client_ip="45.155.205.99" status=200
| table timestamp client_ip method uri status host user_agent


Screenshot: HTTP 200 events

screenshots/10_http_200_analysis.png

The default host field only showed splunk (the forwarder/indexer host), so I used spath to pull the actual web server name out of the raw JSON payload.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search client_ip="45.155.205.99" status=200
| spath input=_raw path=host output=web_server
| table timestamp client_ip method uri status web_server user_agent
| sort timestamp


Screenshot: Actual web server extracted from JSON

screenshots/11_web_server_extraction.png

All six 200 responses came from thc-web01 on 21 November 2026 between 02:00:00 and 02:08:20 UTC—each GET request spaced exactly 100 seconds apart.

Finally, I checked the user_agent string across all 150 requests from this IP:
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search client_ip="45.155.205.99"
| stats count as requests by user_agent
| sort - requests


Screenshot: User-agent results

screenshots/12_user_agent_analysis.png

Every single request used python-requests/2.32. Between the scripted user agent, the 96% 404 rate on sensitive paths, and the fixed 100-second interval on the 200 responses, this looks like automated reconnaissance. Even though a 200 status doesn't confirm data exposure—and user agents are trivial to spoof—this IP is worth escalating for further review.

5. Checking the HTTP 500 server errors
Next, I looked at the 194 HTTP 500 responses to see whether they were spread across both web servers or isolated to one.
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search status=500
| spath input=_raw path=host output=web_server
| stats count as server_errors by web_server
| sort - server_errors


Screenshot: Server error counts

screenshots/13_http_500_server_analysis.png

thc-web02 had 158 errors compared to 36 on thc-web01. To make sure that wasn't just due to higher traffic on web02, I calculated the error rate relative to total requests per server:
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| spath input=_raw path=host output=web_server
| stats count as total_requests count(eval(status=500)) as server_errors by web_server
| eval error_rate=round(server_errors/total_requests*100,2)
| sort - error_rate


Screenshot: Server error rate comparison

screenshots/14_server_error_rate_comparison.png
Server	Requests	HTTP 500	Error rate
thc-web01	1,447	36	2.49%
thc-web02	1,423	158	11.10%

Both servers handled roughly the same traffic volume, so thc-web02 genuinely had about 4.5x the error rate. I broke those 500 errors down by URI to pinpoint the failing endpoint:
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| search status=500
| spath input=_raw path=host output=web_server
| stats count as server_errors by web_server uri
| sort - server_errors


Screenshot: Errors by endpoint

screenshots/15_checkout_error_investigation.png

/checkout on thc-web02 accounted for 122 errors (62.89% of all 500 responses in the entire dataset), while thc-web01 only had 3. I ran one last query to compare /checkout failure rates across both servers:
index="tch-web" source="thc_web.ndjson" sourcetype="_json"
| dedup _raw
| spath input=_raw path=host output=web_server
| search uri="/checkout"
| stats count as total_requests
        count(eval(status=200)) as successful_requests
        count(eval(status=500)) as server_errors
        by web_server
| eval error_rate=round(server_errors/total_requests*100,2)
| sort - error_rate


Screenshot: Checkout error rates

screenshots/16_checkout_failure_rate.png
Server	Checkout requests	HTTP 200	HTTP 500	Other	Error rate
thc-web01	129	115	3	11	2.33%
thc-web02	231	94	122	15	52.81%
Total	360	209	125	26	34.72%

Over half of /checkout requests hitting thc-web02 failed with 500 errors. Also, 45.155.205.99 triggered zero 500 responses, so this looks like an application or backend problem on web02 rather than fallout from the scanner.

6. MITRE ATT&CK mapping
Reconnaissance (TA0043) — T1595: Active Scanning: Matches the behaviour from 45.155.205.99 (scripted python-requests user agent, repeated probing of sensitive paths, and fixed-interval requests).

I didn't map the duplicate logs or the /checkout errors to ATT&CK since both point to operational/application issues rather than adversarial activity.

7. Next steps & triage recommendations
If this were a live environment, here is how I would route each issue:
Finding	Suggested priority	Owner	Action
Duplicate log ingestion	Medium	SIEM engineering	Check inputs.conf on the forwarder, fix the tch -web sourcetype typo, and stop duplicate ingestion without altering raw evidence.
Suspected scanning (45.155.205.99)	High	Tier 2 SOC	Verify whether the IP belongs to an authorized scanner, check WAF/auth logs, and confirm with the app team that the six 200 responses didn't expose sensitive content.
/checkout errors on thc-web02	High	Application support	Check application stack traces, recent deployments on web02, and database/payment gateway connectivity, then monitor error rates after patching.


8. Scope & limitations
Because this investigation only used HTTP access logs:
- I couldn't see response bodies, so I can't confirm whether the six HTTP 200 responses to 45.155.205.99 exposed sensitive data.
- I didn't have authentication logs, WAF telemetry, or backend application traces to verify user impact on /checkout or confirm the scanner's intent.
- Using dedup _raw works here because the dataset has no sub-second unique event IDs and the duplicates came from re-indexing the same file, though in production I'd fix the ingestion pipeline rather than rely on search-time deduplication.

Key takeaways
Validate ingestion first: Checking dc(_raw) early caught 80% duplicate data that would have thrown off every metric in the lab.

Rates matter more than raw counts: Comparing HTTP 500 percentages per server made thc-web02's /checkout failure obvious.

Separate security alerts from ops bugs: Not every spike in errors is an attack—correlating client IPs against status codes helped isolate the automated scanner from the broken checkout service.

References
Splunk Documentation

MITRE ATT&CK — T1595: Active Scanning

MDN Web Docs — HTTP Response Status Codes
