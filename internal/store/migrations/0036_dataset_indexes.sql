-- Indexes for long follows: a 72-hour follow writes two child datasets per
-- committed batch, about 200,000 rows. Dataset lists are read by network
-- and kind (the Follow view every 5 s), and a dataset deletion checks that
-- no follow batch references it.
CREATE INDEX datasets_network_kind ON datasets (network_id, kind);
CREATE INDEX follow_batches_headers ON follow_batches (headers_dataset);
CREATE INDEX follow_batches_observations ON follow_batches (observations_dataset);
