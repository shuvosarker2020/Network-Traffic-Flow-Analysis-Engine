/**
 * ECharts Configuration and Visualizations for AegisFlow
 */

const darkTheme = {
  backgroundColor: 'transparent',
  textStyle: { color: '#94a3b8', fontFamily: '-apple-system, sans-serif' },
  title: { textStyle: { color: '#f8fafc' } },
  tooltip: {
    backgroundColor: 'rgba(15, 23, 42, 0.95)',
    borderColor: '#334155',
    textStyle: { color: '#f8fafc' },
    padding: [10, 14],
    appendToBody: true
  }
};

let chartThroughput = null;
let chartAppPie = null;
let chartDirectionPie = null;
let chartPeeringRatio = null;
let chartSiteToSite = null;
let chartQosPie = null;
let chartCapacity = null;
let chartPatternTimeseries = null;
let chartSankey = null;
let chartRankedBar = null;
let chartTreemap = null;
let chartSunburst = null;

function initCharts() {
  const elThroughput = document.getElementById('chart-throughput');
  if (elThroughput) chartThroughput = echarts.init(elThroughput);

  const elApp = document.getElementById('chart-applications-pie');
  if (elApp) chartAppPie = echarts.init(elApp);

  const elDir = document.getElementById('chart-direction-pie');
  if (elDir) chartDirectionPie = echarts.init(elDir);

  const elPeer = document.getElementById('chart-peering-ratio');
  if (elPeer) chartPeeringRatio = echarts.init(elPeer);

  const elSite = document.getElementById('chart-site-to-site');
  if (elSite) chartSiteToSite = echarts.init(elSite);

  const elQos = document.getElementById('chart-qos-distribution');
  if (elQos) chartQosPie = echarts.init(elQos);

  const elCap = document.getElementById('chart-capacity-forecast');
  if (elCap) chartCapacity = echarts.init(elCap);

  const elPattern = document.getElementById('chart-pattern-timeseries');
  if (elPattern) chartPatternTimeseries = echarts.init(elPattern);

  const elSankey = document.getElementById('chart-pattern-sankey');
  if (elSankey) chartSankey = echarts.init(elSankey);

  const elBar = document.getElementById('chart-pattern-bar');
  if (elBar) chartRankedBar = echarts.init(elBar);

  const elTreemap = document.getElementById('chart-pattern-treemap');
  if (elTreemap) chartTreemap = echarts.init(elTreemap);

  const elSunburst = document.getElementById('chart-pattern-sunburst');
  if (elSunburst) chartSunburst = echarts.init(elSunburst);

  window.addEventListener('resize', () => {
    [chartThroughput, chartAppPie, chartDirectionPie, chartPeeringRatio, chartSiteToSite, 
     chartQosPie, chartCapacity, chartPatternTimeseries, chartSankey, chartRankedBar, chartTreemap, chartSunburst]
      .forEach(c => c && c.resize());
  });
}

function formatLocalTimeLabel(tp, withDate = false) {
  if (!tp) return '';
  const s = String(tp);
  // If already HH:MM (no date/Z), return as-is
  if (/^\d{2}:\d{2}$/.test(s)) return s;
  const iso = (s.includes('T') && !s.endsWith('Z') && !s.includes('+')) ? s + 'Z' : s;
  const dt = new Date(iso);
  if (isNaN(dt.getTime())) return s;
  if (withDate) {
    return dt.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function updateThroughputChart(timeseriesData) {
  if (!chartThroughput) return;

  const times = timeseriesData.map(d => formatLocalTimeLabel(d.time_point, false));
  const mbpsVals = timeseriesData.map(d => Math.round(d.mbps));

  const option = {
    ...darkTheme,
    grid: { top: 20, right: 30, bottom: 25, left: 55 },
    tooltip: {
      ...darkTheme.tooltip,
      trigger: 'axis',
      formatter: '{b}<br/><span style="color:#06b6d4">●</span> Wire Rate: <b>{c} Mbps</b>'
    },
    xAxis: {
      type: 'category',
      data: times,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    series: [{
      name: 'Throughput',
      type: 'line',
      smooth: true,
      showSymbol: false,
      lineStyle: { width: 3, color: '#06b6d4' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(6, 182, 212, 0.45)' },
          { offset: 1, color: 'rgba(6, 182, 212, 0.01)' }
        ])
      },
      data: mbpsVals
    }]
  };
  chartThroughput.setOption(option);
}

function updateAppPieChart(apps) {
  if (!chartAppPie) return;
  const data = (apps || []).filter(a => Number(a.bytes || 0) > 0).map(a => ({ name: a.application, value: a.bytes }));
  if (!data.length) {
    chartAppPie.setOption({
      ...darkTheme,
      graphic: [{ type: 'text', left: 'center', top: 'middle', style: { text: 'No application data in window', fill: '#64748b', fontSize: 12 } }],
      series: []
    }, true);
    return;
  }
  const colors = ['#06b6d4', '#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981', '#64748b'];

  const option = {
    ...darkTheme,
    graphic: [],
    tooltip: { trigger: 'item', formatter: '{b}: {d}%' },
    legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 10 }, type: 'scroll' },
    series: [{
      name: 'Application',
      type: 'pie',
      radius: ['36%', '58%'],
      center: ['50%', '43%'],
      avoidLabelOverlap: true,
      itemStyle: { borderRadius: 6, borderColor: '#0f172a', borderWidth: 2 },
      color: colors,
      label: { show: true, color: '#e2e8f0', fontSize: 11, formatter: '{b}: {d}%' },
      labelLine: { show: true, length: 10, length2: 8, lineStyle: { color: '#475569' } },
      data: data
    }]
  };
  chartAppPie.setOption(option, true);
}

function updateDirectionPieChart(data) {
  if (!chartDirectionPie) return;
  const clean = (data || []).filter(d => Number(d.value || 0) > 0);
  if (!clean.length) {
    chartDirectionPie.setOption({
      ...darkTheme,
      graphic: [{ type: 'text', left: 'center', top: 'middle', style: { text: 'No direction data in window', fill: '#64748b', fontSize: 12 } }],
      series: []
    }, true);
    return;
  }
  const colors = ['#3b82f6', '#10b981', '#f59e0b', '#8b5cf6'];
  const option = {
    ...darkTheme,
    graphic: [],
    tooltip: { trigger: 'item', formatter: '{b}: {d}%' },
    legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 10 }, type: 'scroll' },
    series: [{
      name: 'Direction',
      type: 'pie',
      radius: ['36%', '58%'],
      center: ['50%', '43%'],
      avoidLabelOverlap: true,
      itemStyle: { borderRadius: 6, borderColor: '#0f172a', borderWidth: 2 },
      color: colors,
      label: { show: true, color: '#e2e8f0', fontSize: 11, formatter: '{b}: {d}%' },
      labelLine: { show: true, length: 10, length2: 8, lineStyle: { color: '#475569' } },
      data: clean
    }]
  };
  chartDirectionPie.setOption(option, true);
}

function updatePeeringRatioChart(categories) {
  if (!chartPeeringRatio) return;
  const data = categories.map(c => ({ name: c.dst_as_category || 'Other', value: c.bytes }));
  const colors = ['#10b981', '#ef4444', '#3b82f6', '#8b5cf6'];

  const option = {
    ...darkTheme,
    tooltip: { trigger: 'item', formatter: '{b}: {d}%' },
    legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 11 } },
    series: [{
      name: 'Transit vs Peering',
      type: 'pie',
      radius: ['40%', '65%'],
      center: ['50%', '42%'],
      itemStyle: { borderRadius: 6, borderColor: '#0f172a', borderWidth: 2 },
      color: colors,
      label: { show: false },
      data: data
    }]
  };
  chartPeeringRatio.setOption(option);
}

function updateSiteToSiteChart(sites) {
  if (!chartSiteToSite) return;
  const categories = sites.map(s => `${s.src_site} → ${s.dst_site_or_cloud}`);
  const vals = sites.map(s => s.mbps);

  const option = {
    ...darkTheme,
    grid: { top: 20, right: 30, bottom: 60, left: 60 },
    tooltip: { trigger: 'axis', formatter: '{b}<br/>Throughput: <b>{c} Mbps</b>' },
    xAxis: {
      type: 'category',
      data: categories,
      axisLabel: { rotate: 30, color: '#94a3b8', fontSize: 10 },
      axisLine: { lineStyle: { color: '#334155' } }
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    series: [{
      type: 'bar',
      barWidth: '40%',
      itemStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: '#8b5cf6' },
          { offset: 1, color: '#3b82f6' }
        ]),
        borderRadius: [4, 4, 0, 0]
      },
      data: vals
    }]
  };
  chartSiteToSite.setOption(option);
}

function updateQosChart(qosData) {
  if (!chartQosPie) return;
  const data = qosData.map(q => ({ name: q.dscp_name, value: q.bytes }));
  const colors = ['#10b981', '#3b82f6', '#f59e0b', '#ef4444', '#8b5cf6', '#64748b'];

  const option = {
    ...darkTheme,
    tooltip: { trigger: 'item', formatter: '{b}: {d}%' },
    series: [{
      name: 'DSCP Class',
      type: 'pie',
      radius: ['45%', '70%'],
      itemStyle: { borderRadius: 6, borderColor: '#0f172a', borderWidth: 2 },
      color: colors,
      label: { show: false },
      data: data
    }]
  };
  chartQosPie.setOption(option);
}

function updateCapacityChart(forecast) {
  if (!chartCapacity) return;

  const points = forecast.data_points || [];
  const days = points.map(p => p.day);
  const peaks = points.map(p => p.peak_mbps);

  // Add 3 projected future days
  const lastDay = new Date(days[days.length - 1] || Date.now());
  const futureDays = [];
  const futureVals = [];
  for (let i = 1; i <= 7; i++) {
    const nextDate = new Date(lastDay);
    nextDate.setDate(lastDay.getDate() + (i * 5));
    futureDays.push(nextDate.toISOString().split('T')[0]);
    futureVals.push(peaks[peaks.length - 1] * (1 + (i * 0.035)));
  }

  const allDays = [...days, ...futureDays];
  const historySeries = [...peaks, ...Array(futureDays.length).fill(null)];
  const forecastSeries = [...Array(days.length - 1).fill(null), peaks[peaks.length - 1], ...futureVals];
  const threshold85 = Array(allDays.length).fill(forecast.threshold_85_mbps);

  const option = {
    ...darkTheme,
    grid: { top: 20, right: 30, bottom: 30, left: 60 },
    legend: { textStyle: { color: '#94a3b8' } },
    tooltip: { trigger: 'axis' },
    xAxis: {
      type: 'category',
      data: allDays,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 10 }
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    series: [
      {
        name: 'Historical Peak',
        type: 'line',
        data: historySeries,
        lineStyle: { color: '#06b6d4', width: 2 },
        itemStyle: { color: '#06b6d4' }
      },
      {
        name: 'Projected Trend',
        type: 'line',
        data: forecastSeries,
        lineStyle: { color: '#f59e0b', width: 2, type: 'dashed' },
        itemStyle: { color: '#f59e0b' }
      },
      {
        name: '85% Capacity Limit',
        type: 'line',
        data: threshold85,
        lineStyle: { color: '#ef4444', width: 2, type: 'dotted' },
        showSymbol: false
      }
    ]
  };
  chartCapacity.setOption(option);
}

function updatePatternTimeseriesChart(timeseriesData) {
  if (!chartPatternTimeseries) {
    const el = document.getElementById('chart-pattern-timeseries');
    if (el) chartPatternTimeseries = echarts.init(el);
  }
  if (!chartPatternTimeseries) return;

  const times = timeseriesData.map(d => {
    const dt = new Date(d.time_point);
    return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  });
  const mbpsVals = timeseriesData.map(d => Math.round(d.mbps));

  const option = {
    ...darkTheme,
    grid: { top: 20, right: 30, bottom: 25, left: 55 },
    tooltip: {
      trigger: 'axis',
      formatter: '{b}<br/><span style="color:#06b6d4">●</span> Pattern Rate: <b>{c} Mbps</b>'
    },
    xAxis: {
      type: 'category',
      data: times,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    series: [{
      name: 'Filtered Wire-Rate',
      type: 'line',
      smooth: true,
      showSymbol: false,
      lineStyle: { width: 3, color: '#38bdf8' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(56, 189, 248, 0.45)' },
          { offset: 1, color: 'rgba(56, 189, 248, 0.02)' }
        ])
      },
      data: mbpsVals
    }]
  };
  chartPatternTimeseries.setOption(option);
}

function renderSankeyChart(nodes, links, viewName) {
  let el = document.getElementById('chart-pattern-sankey');
  if (!el) return;
  if (!chartSankey) chartSankey = echarts.init(el);

  if (!nodes || nodes.length === 0) {
    el.style.height = '580px';
    chartSankey.setOption({
      ...darkTheme,
      title: {
        text: viewName || 'Dynamic Flow Graph (Sankey)',
        left: 15,
        top: 10,
        textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
      },
      graphic: [{
        type: 'text',
        left: 'center',
        top: 'middle',
        style: {
          text: 'No flow telemetry available — waiting for NetFlow / IPFIX / sFlow packets',
          fill: '#64748b',
          fontSize: 13,
          fontFamily: 'sans-serif'
        }
      }],
      series: []
    }, true);
    chartSankey.resize();
    return;
  }

  const colCounts = [0, 0, 0, 0];
  nodes.forEach(n => {
    const d = typeof n.depth === 'number' ? n.depth : (parseInt(String(n.name || '0').split('::')[0], 10) || 0);
    colCounts[d] = (colCounts[d] || 0) + 1;
  });
  const maxCol = Math.max(...colCounts, 1);
  const dynGap = maxCol > 45 ? 5 : (maxCol > 28 ? 7 : (maxCol > 16 ? 10 : 14));
  const dynFont = maxCol > 55 ? 10 : 11;
  let targetHeight;
  if (maxCol <= 22) {
    targetHeight = Math.max(560, Math.min(720, maxCol * 24 + 130));
  } else if (maxCol <= 46) {
    targetHeight = Math.max(660, Math.min(860, maxCol * 17 + 100));
  } else {
    targetHeight = maxCol * 13 + Math.max(0, maxCol - 1) * dynGap + 95;
  }
  const minSafeHeight = Math.max(0, maxCol - 1) * dynGap + maxCol * 6 + 95;
  const dynHeight = Math.max(targetHeight, minSafeHeight);
  el.style.height = `${dynHeight}px`;

  const option = {
    ...darkTheme,
    title: {
      text: viewName || 'Dynamic Flow Graph (Sankey)',
      left: 15,
      top: 10,
      textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
    },
    tooltip: {
      ...darkTheme.tooltip,
      trigger: 'item',
      triggerOn: 'mousemove',
      formatter: function(params) {
        if (params.dataType === 'edge') {
          const sName = params.data.sourceDisplay || params.data.source.replace(/^\d+::/, '').replace(/ \((Entry|Exit)\)/, '');
          const tName = params.data.targetDisplay || params.data.target.replace(/^\d+::/, '').replace(/ \((Entry|Exit)\)/, '');
          return `<div class="font-sans text-xs">
            <div class="text-slate-400 font-semibold mb-1">Flow Link</div>
            <div class="text-white font-mono text-sm">${sName} <span class="text-cyan-400">➔</span> ${tName}</div>
            <div class="mt-2 text-cyan-400 font-bold">${params.data.value.toLocaleString()} Mbps</div>
            <div class="mt-1 text-[10px] text-slate-400">Click link to drill down</div>
          </div>`;
        } else {
          const displayName = (params.data.display || params.data.name).replace(/^\d+::/, '').replace(/ \((Entry|Exit)\)/, '');
          const stageName = params.data.stage || 'Stage';
          const isComb = !!(params.data.is_combined_prefixes || params.data.is_combined_sources);
          const hint = isComb
            ? 'Click to view all combined prefixes / sources'
            : 'Click node to filter &amp; inspect ASN / Prefix / Interface details';
          return `<div class="font-sans text-xs">
            <div class="text-slate-400 font-semibold">${stageName}</div>
            <div class="text-white font-mono text-sm font-bold">${displayName}</div>
            <div class="mt-1 text-emerald-400 font-bold">Aggregated: ${(params.value || 0).toLocaleString()} Mbps</div>
            <div class="mt-1 text-[10px] ${isComb ? 'text-amber-300 font-semibold' : 'text-cyan-300'}">${hint}</div>
          </div>`;
        }
      }
    },
    series: [{
      type: 'sankey',
      layoutIterations: 0,
      top: 55,
      bottom: 25,
      left: 25,
      right: 210,
      nodeWidth: 16,
      nodeGap: dynGap,
      nodeAlign: 'justify',
      draggable: true,
      focusNodeAdjacency: 'allEdges',
      data: nodes,
      links: links,
      label: {
        color: '#f1f5f9',
        fontSize: dynFont,
        fontFamily: 'monospace',
        formatter: function(params) {
          const raw = params.data.display || params.data.name;
          const clean = String(raw).replace(/^\d+::/, '').replace(/ \((Entry|Exit)\)/, '');
          if (params.data.depth === 1 && Number(params.value) > 0) {
            return `${clean} (${Number(params.value).toLocaleString(undefined, { maximumFractionDigits: 1 })} Mbps)`;
          }
          return clean;
        }
      },
      lineStyle: {
        color: 'gradient',
        curveness: 0.5,
        opacity: 0.38
      },
      itemStyle: {
        borderWidth: 1,
        borderColor: 'rgba(255,255,255,0.2)'
      }
    }]
  };
  chartSankey.setOption(option, true);
  chartSankey.off('click');
  chartSankey.on('click', function(params) {
    if (typeof window.handleSankeyDrilldown !== 'function') return;
    if (params.dataType === 'node' && params.data) {
      const rawName = String(params.data.name || '');
      const depth = typeof params.data.depth === 'number' ? params.data.depth : parseInt(rawName.split('::')[0], 10);
      const display = String(params.data.display || rawName.replace(/^\d+::/, '')).trim();
      window.handleSankeyDrilldown({
        type: 'node',
        depth,
        display,
        isCombinedPrefixes: !!params.data.is_combined_prefixes,
        isCombinedSources: !!params.data.is_combined_sources
      });
    } else if (params.dataType === 'edge' && params.data) {
      const sRaw = String(params.data.source || '');
      const tRaw = String(params.data.target || '');
      const sParts = sRaw.split('::');
      const tParts = tRaw.split('::');
      window.handleSankeyDrilldown({
        type: 'edge',
        sourceDepth: parseInt(sParts[0], 10),
        sourceDisplay: params.data.sourceDisplay || sParts.slice(1).join('::'),
        targetDepth: parseInt(tParts[0], 10),
        targetDisplay: params.data.targetDisplay || tParts.slice(1).join('::')
      });
    }
  });
  chartSankey.resize();
}

function renderRankedBarChart(barsData, barCategory = 'providers') {
  let el = document.getElementById('chart-pattern-bar');
  if (!el) return;
  if (!chartRankedBar) chartRankedBar = echarts.init(el);

  const dataset = (barsData && barsData[barCategory]) ? barsData[barCategory] : (barsData?.providers || { labels: [], values: [], colors: [] });
  const labels = [...(dataset.labels || [])].reverse();
  const values = [...(dataset.values || [])].reverse();
  const colors = [...(dataset.colors || [])].reverse();

  const titleMap = {
    providers: 'Top CDN & Autonomous System Providers (Wire-Rate Mbps)',
    prefixes: 'Top Destination IP Prefixes & Subnets (Wire-Rate Mbps)',
    interconnects: 'Interconnect & Peering Routing Distribution (Wire-Rate Mbps)',
    interfaces: 'Top Interfaces & Descriptions (Wire-Rate Mbps)'
  };

  el.style.height = `${Math.max(520, labels.length * 26 + 90)}px`;

  const option = {
    ...darkTheme,
    title: {
      text: titleMap[barCategory] || 'Ranked Bandwidth Distribution',
      left: 15,
      top: 10,
      textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
    },
    grid: { top: 50, right: 90, bottom: 25, left: 220 },
    tooltip: {
      ...darkTheme.tooltip,
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      formatter: function(params) {
        const item = params[0];
        return `<div class="font-sans text-xs">
          <div class="text-slate-400 font-mono">${item.name}</div>
          <div class="text-cyan-400 font-bold text-sm mt-1">${(item.value || 0).toLocaleString()} Mbps</div>
        </div>`;
      }
    },
    xAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    yAxis: {
      type: 'category',
      data: labels,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#cbd5e1', fontSize: 11, fontFamily: 'monospace' }
    },
    series: [{
      name: 'Throughput',
      type: 'bar',
      barWidth: 16,
      itemStyle: {
        borderRadius: [0, 4, 4, 0],
        color: function(params) {
          return colors[params.dataIndex] || '#06b6d4';
        }
      },
      label: {
        show: true,
        position: 'right',
        color: '#94a3b8',
        fontSize: 10,
        fontFamily: 'monospace',
        formatter: '{c} Mbps'
      },
      data: values
    }]
  };
  chartRankedBar.setOption(option, true);
  chartRankedBar.off('click');
  chartRankedBar.on('click', function(params) {
    if (barCategory === 'prefixes' && params && params.name && !String(params.name).startsWith('Other ') && typeof window.openSubnetHistoryModal === 'function') {
      window.openSubnetHistoryModal(params.name);
    }
  });
  chartRankedBar.resize();
}

function renderTreemapChart(treemapData) {
  let el = document.getElementById('chart-pattern-treemap');
  if (!el) return;
  if (!chartTreemap) chartTreemap = echarts.init(el);

  const option = {
    ...darkTheme,
    title: {
      text: 'Hierarchical Bandwidth Treemap Matrix (Drilldown View)',
      left: 15,
      top: 10,
      textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
    },
    tooltip: {
      ...darkTheme.tooltip,
      formatter: function(info) {
        return `<div class="font-sans text-xs">
          <div class="text-slate-400 font-semibold">${info.name}</div>
          <div class="text-cyan-400 font-bold text-sm mt-1">${(info.value || 0).toLocaleString()} Mbps</div>
        </div>`;
      }
    },
    series: [{
      name: 'Traffic Volume',
      type: 'treemap',
      top: 50,
      bottom: 20,
      left: 20,
      right: 20,
      roam: false,
      leafDepth: 2,
      drillDownIcon: '▶',
      visibleMin: 50,
      label: {
        show: true,
        formatter: '{b}\n{c} M',
        color: '#f8fafc',
        fontSize: 11,
        fontFamily: 'monospace'
      },
      itemStyle: {
        borderColor: '#0f172a',
        borderWidth: 2,
        gapWidth: 2
      },
      levels: [
        { itemStyle: { borderColor: '#1e293b', borderWidth: 3, gapWidth: 3 } },
        { colorSaturation: [0.35, 0.65], itemStyle: { borderColorSaturation: 0.7, gapWidth: 2 } }
      ],
      data: treemapData.children || []
    }]
  };
  chartTreemap.setOption(option, true);
  chartTreemap.resize();
}

function renderSunburstChart(sunburstData) {
  let el = document.getElementById('chart-pattern-sunburst');
  if (!el) return;
  if (!chartSunburst) chartSunburst = echarts.init(el);

  const option = {
    ...darkTheme,
    title: {
      text: 'Radial Multi-Ring Flow Sunburst Hierarchy',
      left: 15,
      top: 10,
      textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
    },
    tooltip: {
      ...darkTheme.tooltip,
      trigger: 'item',
      formatter: function(params) {
        return `<div class="font-sans text-xs">
          <div class="text-slate-400">${params.treePathInfo ? params.treePathInfo.map(p => p.name).filter(Boolean).join(' ➔ ') : params.name}</div>
          <div class="text-cyan-400 font-bold text-sm mt-1">${(params.value || 0).toLocaleString()} Mbps</div>
        </div>`;
      }
    },
    series: [{
      type: 'sunburst',
      data: sunburstData,
      radius: ['15%', '85%'],
      label: {
        rotate: 'radial',
        color: '#f8fafc',
        fontSize: 10,
        fontFamily: 'monospace'
      },
      itemStyle: {
        borderRadius: 4,
        borderWidth: 2,
        borderColor: '#0f172a'
      }
    }]
  };
  chartSunburst.setOption(option, true);
  chartSunburst.resize();
}

function renderAreaTrendChart(timeseriesData) {
  let el = document.getElementById('chart-pattern-timeseries');
  if (!el) return;
  if (!chartPatternTimeseries) chartPatternTimeseries = echarts.init(el);

  const times = timeseriesData.map(d => formatLocalTimeLabel(d.time_point, false));
  const mbpsVals = timeseriesData.map(d => Math.round(d.mbps));

  const option = {
    ...darkTheme,
    title: {
      text: 'Dynamic Time-Series Wire-Rate Wave (1-Min Resolution)',
      left: 15,
      top: 10,
      textStyle: { color: '#f8fafc', fontSize: 13, fontWeight: 600 }
    },
    grid: { top: 50, right: 30, bottom: 25, left: 55 },
    tooltip: {
      ...darkTheme.tooltip,
      trigger: 'axis',
      formatter: '{b}<br/><span style="color:#06b6d4">●</span> Wire Rate: <b>{c} Mbps</b>'
    },
    xAxis: {
      type: 'category',
      data: times,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: '#1e293b' } },
      axisLabel: { color: '#94a3b8', formatter: '{value} M' }
    },
    series: [{
      name: 'Filtered Wire-Rate',
      type: 'line',
      smooth: true,
      showSymbol: false,
      lineStyle: { width: 3, color: '#06b6d4' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(6, 182, 212, 0.45)' },
          { offset: 1, color: 'rgba(6, 182, 212, 0.02)' }
        ])
      },
      data: mbpsVals
    }]
  };
  chartPatternTimeseries.setOption(option);
  chartPatternTimeseries.resize();
}
