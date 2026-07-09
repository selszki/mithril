-- GhostOut Broker Database Seed
-- 50+ data brokers with removal information

USE ghostout;

-- Clear existing brokers (for clean reinstall)
DELETE FROM brokers;

-- People Search Sites (25)
INSERT INTO brokers (name, url, removal_url, category, requires_verification, requires_email, requires_phone, requires_dob, requires_address, has_captcha, has_opt_out_form, success_rate, avg_response_days) VALUES
('Spokeo', 'spokeo.com', 'spokeo.com/out/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.75, 14),
('WhitePages', 'whitepages.com', 'whitepages.com/suppression-requests', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.70, 21),
('BeenVerified', 'beenverified.com', 'beenverified.com/optout', 'people-search', 1, 1, 1, 1, 1, 1, 1, 0.65, 21),
('TruePeopleSearch', 'truepeoplesearch.com', 'truepeoplesearch.com/removal', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.95, 3),
('FastPeopleSearch', 'fastpeoplesearch.com', 'fastpeoplesearch.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.90, 5),
('That''s Them', 'thatsthem.com', 'thatsthem.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.90, 5),
('PublicRecordsNow', 'publicrecordsnow.com', 'publicrecordsnow.com/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.60, 14),
('Radaris', 'radaris.com', 'radaris.com/page/privacy', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.60, 30),
('Pipl', 'pipl.com', 'pipl.com/remove-from-pipl', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.50, 30),
('Zabasearch', 'zabasearch.com', 'zabasearch.com/block.html', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.70, 14),
('PeekYou', 'peekyou.com', 'peekyou.com/ccpa', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.65, 14),
('USSearch', 'ussearch.com', 'ussearch.com/privacy', 'people-search', 1, 0, 1, 0, 0, 1, 1, 0.55, 21),
('Intelius', 'intelius.com', 'intelius.com/optout', 'people-search', 1, 1, 1, 0, 0, 1, 1, 0.60, 21),
('Instant Checkmate', 'instantcheckmate.com', 'instantcheckmate.com/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.65, 21),
('TruthFinder', 'truthfinder.com', 'truthfinder.com/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.60, 21),
('PeopleFinder', 'peoplefinder.com', 'peoplefinder.com/privacy-policy', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.70, 14),
('AnyWho', 'anywho.com', 'anywho.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.85, 5),
('Addresses', 'addresses.com', 'addresses.com/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.65, 14),
('Advanced Background Checks', 'advancedbackgroundchecks.com', 'advancedbackgroundchecks.com/optout', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.60, 21),
('US Phone Book', 'usphonebook.com', 'usphonebook.com/suppression', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.70, 14),
('People Search Now', 'peoplesearchnow.com', 'peoplesearchnow.com/opt-out', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.92, 3),
('Smart Background Check', 'smartbackgroundcheck.com', 'smartbackgroundcheck.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.88, 5),
('Search People Free', 'searchpeoplefree.com', 'searchpeoplefree.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.85, 5),
('FamilyTreeNow', 'familtreenow.com', 'familtreenow.com/optout', 'people-search', 0, 0, 0, 0, 0, 0, 1, 0.88, 7),
('Voter Records', 'voterecords.com', 'voterecords.com/privacy', 'people-search', 1, 1, 0, 0, 0, 1, 1, 0.40, 30);

-- Background Check Services (10)
INSERT INTO brokers (name, url, removal_url, category, requires_verification, requires_email, requires_phone, requires_dob, requires_address, has_captcha, has_opt_out_form, success_rate, avg_response_days) VALUES
('Checkr', 'checkr.com', 'checkr.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 30),
('GoodHire', 'goodhire.com', 'goodhire.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.55, 21),
('HireRight', 'hireright.com', 'hireright.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 30),
('Sterling', 'sterling.checkr.com', 'checkr.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 30),
('First Advantage', 'fadv.com', 'fadv.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 30),
('GIS (General Information Services)', 'gisins.com', 'gisins.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.45, 30),
('PreEmployment Solutions', 'pes-check.com', 'pes-check.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 21),
('HireVue', 'hirevue.com', 'hirevue.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.55, 21),
('Accurate', 'accurate.com', 'accurate.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.55, 21),
('HireSafe', 'hiresafe.com', 'hiresafe.com/privacy', 'background-check', 1, 1, 0, 0, 0, 1, 1, 0.50, 21);

-- Marketing Data Aggregators (10)
INSERT INTO brokers (name, url, removal_url, category, requires_verification, requires_email, requires_phone, requires_dob, requires_address, has_captcha, has_opt_out_form, success_rate, avg_response_days) VALUES
('Acxiom', 'acxiom.com', 'acxiom.com/ca/opt-out', 'marketing', 1, 1, 0, 0, 1, 1, 1, 0.40, 60),
('LexisNexis', 'lexisnexis.com', 'lexisnexis.com/privacy', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.40, 45),
('Nielsen', 'nielsen.com', 'nielsen.com/privacy', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.35, 45),
('Oracle Data', 'oracle.com', 'oracle.com/legal/privacy', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.40, 30),
('Tapad', 'tapad.com', 'tapad.com/opt-out', 'marketing', 1, 1, 0, 0, 0, 0, 1, 0.70, 14),
('BlueKai', 'bluekai.com', 'bluekai.com/optout', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.50, 21),
('LiveRamp', 'liveramp.com', 'liveramp.com/privacy', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.45, 30),
('Epsilon', 'epsilon.com', 'epsilon.com/privacy', 'marketing', 1, 1, 0, 0, 0, 1, 1, 0.50, 21),
('Experian', 'experian.com', 'experian.com/privacy', 'marketing', 1, 1, 1, 0, 1, 1, 1, 0.50, 30),
('Equifax', 'equifax.com', 'equifax.com/privacy', 'marketing', 1, 1, 1, 0, 1, 1, 1, 0.45, 30);

-- Public Records (5)
INSERT INTO brokers (name, url, removal_url, category, requires_verification, requires_email, requires_phone, requires_dob, requires_address, has_captcha, has_opt_out_form, success_rate, avg_response_days) VALUES
('StateProperty.com', 'stateproperty.com', 'stateproperty.com/contact', 'public-records', 1, 1, 0, 0, 0, 1, 1, 0.30, 45),
('County-RE.com', 'county-re.com', 'county-re.com/privacy', 'public-records', 1, 1, 0, 0, 0, 1, 1, 0.30, 45),
('VoterRecords.com', 'voterrecords.com', 'voterrecords.com/privacy', 'public-records', 1, 1, 0, 0, 0, 1, 1, 0.35, 30),
('InfoTer.com', 'infoter.com', 'infoter.com/privacy', 'public-records', 1, 1, 0, 0, 0, 1, 1, 0.25, 60),
('PublicData.com', 'publicdata.com', 'publicdata.com/privacy', 'public-records', 1, 1, 0, 0, 0, 1, 1, 0.25, 60);

SELECT CONCAT('Inserted ', COUNT(*), ' brokers') as status FROM brokers;
