"""Every source the page reads, in the order the run reports them."""

from newsfeed.sources import changes, cloud, government, microsoft, research, splunk

SOURCES = (
    *microsoft.SOURCES,
    *changes.SOURCES,
    *splunk.SOURCES,
    *government.SOURCES,
    *cloud.SOURCES,
    *research.SOURCES,
)
