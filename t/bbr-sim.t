#! /usr/bin/env perl

use strict;
use warnings;
use List::Util qw(min sum);
use Test::More;

my $simulator = ($ENV{BINARY_DIR} || '.') . '/simulator';
my @seeds = (1, 2, 3);
my @bbr = qw(-- -c bbr -p -d 0.01);

# Match h2o/quicly#814's measurement windows. Count contiguous stream bytes at the receiver,
# excluding warmup. Queue occupancy is averaged over all bottleneck events, including startup.
sub measure {
    my ($binary, $seed, $duration, $warmup, @options) = @_;
    local $ENV{QUICLY_SIM_SEED} = $seed;
    open my $fh, '-|', $binary, '-l', $duration, @options or die "$binary: $!";
    my (%start, %end);
    my ($total, $events) = (0, 0);
    while (<$fh>) {
        if (/^\{"bytes-available": (\d+), "at": ([\d.]+), "packet-src": (\d+)/) {
            $start{$3} = $1 if $2 <= 1000 + $warmup;
            $end{$3} = $1;
        } elsif (/"queue-size": (\d+)/) {
            $total += $1;
            ++$events;
        }
    }
    close $fh or die "$binary failed with status $? (seed $seed)";
    die "no queue samples from $binary" unless $events;
    my @rates = map { ($end{$_} - ($start{$_} // 0)) / ($duration - $warmup) } sort { $a <=> $b } keys %end;
    note sprintf '%s seed %d, %s B/s, mean queue %.0f B', $binary, $seed,
        join(' + ', map { sprintf '%.0f', $_ } @rates), $total / $events;
    return ($total / $events, @rates);
}

sub scenario {
    my ($name, $minimum, $per_flow, @args) = @_;
    subtest $name => sub {
        my (@totals, @reference, @shares);
        my ($queue_sum, $base_queue_sum, $slower_sum, $base_slower_sum) = (0, 0, 0, 0);
        for my $seed (@seeds) {
            my ($queue, @rates) = measure($simulator, $seed, @args);
            is scalar @rates, $per_flow ? 2 : 1, "flow count (seed $seed)";
            cmp_ok $queue, '<=', 10000, "mean queue (seed $seed)" if $name eq 'clean';
            my $total = sum(@rates) // 0;
            cmp_ok $total, '>=', $minimum, "aggregate goodput (seed $seed)";
            push @totals, $total;
            if ($per_flow) {
                for my $i (0, 1) {
                    cmp_ok $rates[$i], '>=', $per_flow, "flow $i goodput (seed $seed)";
                    $shares[$i] += $rates[$i];
                }
            }
            if (my $baseline = $ENV{QUICLY_BBR_BASELINE}) {
                my ($base_queue, @base) = measure($baseline, $seed, @args);
                is scalar @base, scalar @rates, "baseline flow count (seed $seed)";
                push @reference, sum(@base);
                $queue_sum += $queue;
                $base_queue_sum += $base_queue;
                $slower_sum += min(@rates);
                $base_slower_sum += min(@base);
            }
        }
        for my $i (0 .. $#shares) {
            cmp_ok $shares[$i] / @seeds, '>=', 250000, "flow $i mean goodput";
        }
        if (@reference) {
            note sprintf 'mean goodput %.0f B/s, baseline %.0f B/s', sum(@totals) / @seeds, sum(@reference) / @seeds;
            cmp_ok sum(@totals), '>=', sum(@reference), 'mean aggregate goodput matches or beats baseline';
            cmp_ok $slower_sum, '>=', $base_slower_sum, 'slower flow keeps its share' if $per_flow;
            cmp_ok $queue_sum, '<=', $base_queue_sum, 'mean queue no larger than baseline' if $name eq 'clean';
        }
    };
}

scenario('clean', 970000, 0, 20, 5, qw(-b 1000000 -q 0.02), @bbr);
scenario('5% random loss', 850000, 0, 20, 5, qw(-b 1000000 -q 0.02 -r 0.05), @bbr);
scenario('sharing with CUBIC', 950000, 100000, 30, 10, qw(-b 1000000 -q 0.1), @bbr, qw(-- -c cubic -d 0.01));
scenario('staggered BBR flows', 950000, 200000, 30, 10, qw(-b 1000000 -q 0.02), @bbr, @bbr, qw(-s 5));
scenario('sub-millisecond path', 9500000, 0, 5, 1, qw(-b 10000000 -q 0.001 -- -c bbr -p -d 0.00003));

done_testing;
