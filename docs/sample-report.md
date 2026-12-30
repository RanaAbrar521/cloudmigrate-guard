# CloudMigrate Guard report

Input complete: True
Events used: 76 | Duplicates: 0 | Invalid: 0 | Skipped files: 0
Period: 2026-12-08T09:00:00Z to 2026-12-08T16:49:10Z
Anomaly model: enabled | Trained only on earlier baseline hours and scored current hours separately&#46; Anomaly findings are capped at medium severity&#46;
Findings: 6 total; 6 shown at info or above

Identity priorities (all findings)
- 80/100 critical: arn:aws:iam::111122223333:role/ServiceSync
- 50/100 high: arn:aws:iam::111122223333:role/NetworkAdmin
- 50/100 high: arn:aws:iam::111122223333:role/StorageAdmin
- 50/100 high: arn:aws:iam::111122223333:root
- 25/100 medium: arn:aws:iam::111122223333:role/ReportWorker
- 13/100 low: arn:aws:iam::111122223333:role/DatabaseMigration

Findings
- [critical] CMG&#45;001: Trail logging stopped
  Identity: arn:aws:iam::111122223333:role/ServiceSync
  Reason: StopLogging was recorded without an API error for trail &quot;example&#45;migration&#45;trail&quot;&#46; That trail may no longer deliver new events; other trails and event history are not assessed&#46;
  Review: Confirm the change owner and inspect trail status and other audit coverage&#46; Restore required logging through your approved process&#46;
  Events: 111122223333:7c632d91&#45;a7ff&#45;5cdd&#45;b2f0&#45;49bca0dc0864
- [high] CMG&#45;008: Root identity activity
  Identity: arn:aws:iam::111122223333:root
  Reason: CloudTrail identifies the actor as Root for successful DescribeInstances activity&#46; Root use deserves review even when it is authorized; this event alone does not show compromise&#46;
  Review: Confirm whether the task required the root identity and review its authentication and session history&#46; Prefer scoped administrative roles for routine work&#46;
  Events: 111122223333:08c5da38&#45;d570&#45;565a&#45;b6d1&#45;760377bb746b
- [high] CMG&#45;019: Bucket ACL includes a broad public&#45;group grant
  Identity: arn:aws:iam::111122223333:role/StorageAdmin
  Reason: Bucket &quot;example&#45;migration&#45;staging&quot; ACL request specified &quot;public&#45;read&quot;&#46; Block Public Access and Object Ownership may still prevent access; this is not proof of exposure&#46;
  Review: Confirm the bucket purpose and review ACLs, Object Ownership and effective Block Public Access before deciding whether access is unintended&#46;
  Events: 111122223333:5393a373&#45;8a1d&#45;5960&#45;970c&#45;5d15bc5970e9
- [high] CMG&#45;022: World&#45;wide ingress includes administrative ports
  Identity: arn:aws:iam::111122223333:role/NetworkAdmin
  Reason: Security group &quot;sg&#45;example000000001&quot; ingress request includes TCP ports 22 from 0&#46;0&#46;0&#46;0/0&#46; Routing, public addresses and other controls must be checked before inferring network reachability&#46;
  Review: Review the requested access, public addresses, routes and other network controls&#46; Restrict administrative ingress to approved sources where appropriate&#46;
  Events: 111122223333:a12b4020&#45;1b24&#45;57a8&#45;88e8&#45;bfd9f9b06498
- [medium] ANOM&#45;001: Unusual identity activity compared with earlier logs
  Identity: arn:aws:iam::111122223333:role/DatabaseMigration
  Reason: During the UTC hour starting 2026&#45;12&#45;08T14:00:00Z, observed failed&#45;call fraction 100&#46;0% versus baseline median 0&#46;0%; 1 API events versus baseline median 8; explicit write&#45;call fraction 100&#46;0% versus baseline median 24&#46;0%; 1 distinct API names versus baseline median 4&#46; IsolationForest decision score &#45;0&#46;068586; reference medians pool all baseline identities&#46; This indicates unusual activity in the supplied logs, not proof or probability of an attack&#46;
  Review: Compare the listed events with approved migration work, identity ownership, and change records&#46; Review the baseline&#x27;s representativeness before escalation&#46;
  Events: 111122223333:9d66a0b6&#45;a402&#45;54e3&#45;8aa0&#45;4ab9475c29df
- [medium] ANOM&#45;001: Unusual identity activity compared with earlier logs
  Identity: arn:aws:iam::111122223333:role/ReportWorker
  Reason: During the UTC hour starting 2026&#45;12&#45;08T16:00:00Z, observed 60 API events versus baseline median 8; 12 source addresses versus baseline median 2; 4 regions versus baseline median 1; 8 distinct API names versus baseline median 4&#46; IsolationForest decision score &#45;0&#46;030909; reference medians pool all baseline identities&#46; This indicates unusual activity in the supplied logs, not proof or probability of an attack&#46;
  Review: Compare the listed events with approved migration work, identity ownership, and change records&#46; Review the baseline&#x27;s representativeness before escalation&#46;
  Events: 111122223333:0ae82c25&#45;8312&#45;5206&#45;adc2&#45;dd00557147f9, 111122223333:76879db9&#45;5b28&#45;5acd&#45;9fee&#45;dd293b4f44ac, 111122223333:77f0e745&#45;8432&#45;5d1c&#45;a04b&#45;f93a76150777, 111122223333:11bdbe88&#45;fff2&#45;5b43&#45;a573&#45;1b5a38e1b26d, 111122223333:ff720990&#45;a1e3&#45;5340&#45;b850&#45;3fe35d31a655, 111122223333:6e531d79&#45;cfb6&#45;577b&#45;ae60&#45;87bd031abc56, 111122223333:d0182e4c&#45;ad11&#45;58d4&#45;896c&#45;e3e246c3c4f1, 111122223333:0416010c&#45;444d&#45;5ac5&#45;87ed&#45;094e38116e2b, 111122223333:83c34a83&#45;dbcb&#45;57e7&#45;9f53&#45;a853f0b5d75f, 111122223333:619474c2&#45;a5d0&#45;5634&#45;a751&#45;3241a49a3a55, 111122223333:2c0914e4&#45;bbcf&#45;55ea&#45;bc17&#45;dfb813d4505b, 111122223333:7fcf2008&#45;e6f5&#45;5fcc&#45;81ae&#45;28108f1a627d, 111122223333:ca7efddd&#45;ba20&#45;5ade&#45;b170&#45;7005eff99a8f, 111122223333:3b825ce0&#45;5297&#45;58f2&#45;944d&#45;6d1ec244fcf7, 111122223333:2a5c147b&#45;9a4c&#45;52b4&#45;8fa3&#45;503001f17bd2, 111122223333:f1e057f8&#45;1265&#45;5fdc&#45;82bf&#45;0f885a98241f, 111122223333:9e5671e6&#45;e56e&#45;5b9b&#45;b422&#45;97ac650ff76a, 111122223333:6b5751a6&#45;83ad&#45;5a66&#45;a84f&#45;aad05f917d12, 111122223333:707615fd&#45;fcec&#45;53b1&#45;89e3&#45;14b943a75bc8, 111122223333:55b1c267&#45;5b88&#45;53e4&#45;9a6e&#45;cca44ae026d4, 111122223333:9d0a5f17&#45;a530&#45;5174&#45;8703&#45;feee1f708845, 111122223333:27aa0eda&#45;8f2d&#45;5597&#45;96a6&#45;2bee5f8ed8da, 111122223333:d3a191a6&#45;5280&#45;55bf&#45;b4cb&#45;d0923da2bb92, 111122223333:8836ef4e&#45;0aab&#45;5651&#45;8793&#45;c7ddea18856d, 111122223333:eae65917&#45;a965&#45;569b&#45;9120&#45;f4438271a9fa, 111122223333:6f52b162&#45;f431&#45;5c6b&#45;94bf&#45;cd790c624f34, 111122223333:393b0c55&#45;5bbd&#45;577f&#45;9927&#45;139f87f7990c, 111122223333:64f09ddb&#45;1ea4&#45;597c&#45;8caf&#45;73084cd61e71, 111122223333:a663366f&#45;1c01&#45;54c6&#45;9a75&#45;3ac5db2bb19d, 111122223333:643029b0&#45;38f0&#45;513c&#45;be5b&#45;3b19576655dc, 111122223333:00e36ef7&#45;c9fb&#45;5681&#45;9c12&#45;c9192bd4ad2b, 111122223333:70d93c35&#45;4e16&#45;5e9d&#45;a0d6&#45;574e84dc6a21, 111122223333:3a852d42&#45;8eac&#45;5409&#45;85dc&#45;b279cfa3640c, 111122223333:14647ba7&#45;95e0&#45;5c7a&#45;b803&#45;6cfa35859d0c, 111122223333:dcdc151f&#45;b00f&#45;5b5c&#45;93f6&#45;716b66740fe1, 111122223333:5ff2a287&#45;b262&#45;5d5b&#45;875b&#45;572820dbe08d, 111122223333:10e8e202&#45;c5ea&#45;5740&#45;864c&#45;9f0c6f76870f, 111122223333:ceda03c5&#45;f540&#45;54a8&#45;9971&#45;a1f17ac4f864, 111122223333:09ab8372&#45;24d0&#45;5c8c&#45;a874&#45;ad2122f1808c, 111122223333:8d83eb0b&#45;777e&#45;5f42&#45;b40c&#45;ff95953cfa20, 111122223333:51d40bc4&#45;2529&#45;5bd9&#45;8bb1&#45;67a34e8c9f5f, 111122223333:f5ab2faa&#45;19f9&#45;5495&#45;83f3&#45;675fc88534aa, 111122223333:43aa7e8f&#45;688e&#45;5517&#45;b7c5&#45;4e27f2ac3eba, 111122223333:a63b3913&#45;5815&#45;56a9&#45;b382&#45;19b1487ad7f0, 111122223333:1288a61d&#45;5e0e&#45;5be3&#45;82e0&#45;75331086747c, 111122223333:df60c17d&#45;4ad8&#45;5d61&#45;b9c7&#45;e787f3b32666, 111122223333:41fd04a2&#45;295b&#45;53dd&#45;8b6d&#45;ef07c10a46c4, 111122223333:9eb45afd&#45;52b4&#45;5c7e&#45;bd0c&#45;cd39a7d1d91d, 111122223333:d3ac0364&#45;6a11&#45;57da&#45;af31&#45;9ce7ef6699fc, 111122223333:51f35b74&#45;0519&#45;5910&#45;aacc&#45;e72463114d84, 111122223333:4a7d8322&#45;2962&#45;51ba&#45;8deb&#45;0efec12c1764, 111122223333:8c295160&#45;fdd7&#45;5f3d&#45;974d&#45;d48596ed5bfd, 111122223333:6effecd7&#45;abd2&#45;5b07&#45;bdd4&#45;5958143fcb6b, 111122223333:1f95318f&#45;fb9c&#45;535f&#45;965d&#45;6e1ed9845792, 111122223333:77fc6a8c&#45;2188&#45;519e&#45;b2d3&#45;930fa704043d, 111122223333:9b1e17ba&#45;806f&#45;5b6c&#45;b255&#45;b8cbb96e6f24, 111122223333:f5067343&#45;e354&#45;54b4&#45;85bb&#45;5d06e797311d, 111122223333:5ff16f94&#45;357f&#45;5009&#45;b9a1&#45;6da7735de9e8, 111122223333:b847b1f6&#45;167f&#45;5fee&#45;8bc2&#45;8a0e21681c73, 111122223333:161e98ae&#45;a592&#45;50ce&#45;9ce5&#45;3a4c1b92b7a3

Limits
- A finding is a triage signal, not proof of compromise or a verified current resource state&#46;
- Scores are analyst&#45;selected priorities, not probabilities of an attack&#46;
- Only supplied log events are reviewed&#46; Missing event coverage and unlogged activity remain unknown&#46;
- Raw request and response payloads are excluded from exported evidence; identities and source IPs remain sensitive&#46;
