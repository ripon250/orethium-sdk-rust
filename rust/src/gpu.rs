//! Explicit hardware work on public Devnet jobs. The browser and native
//! clients compile the same WGSL. No private signing keys enter the device.
use data_encoding::HEXLOWER;
use orethium_local::{
    Result,
    miner::{Work, gpu_work, return_gpu},
};
use pollster::block_on;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    sync::{atomic::AtomicBool, mpsc},
    time::Duration,
};
use wgpu::{Backends, BufferUsages};
use zeroize::Zeroizing;

const REPORT_SIZE: u64 = 36;
const COMMANDS: &str = "oth-gpu self-test [backend]\noth-gpu scan JOB START COUNT [backend]\noth-gpu paired PAIR GENESIS START COUNT [backend]\nCOUNT 1..65536. Backends: auto, vulkan, dx12, metal. One bounded request per call.";

fn kernel() -> Result<&'static str> {
    include_str!("../../web/gpu.js")
        .split_once("const kernel = \x60")
        .and_then(|(_, tail)| tail.split_once("\x60;"))
        .map(|(code, _)| code)
        .ok_or_else(|| "Embedded shader unavailable".into())
}

struct Batch<'a> {
    work: &'a Work,
    challenge: [u8; 32],
    start: u32,
    count: u32,
    shift: u32,
}

impl<'a> Batch<'a> {
    fn new(work: &'a Work, start: u32, count: u32) -> Result<Self> {
        let job = work.gpu_job(start, count)?;
        let challenge = HEXLOWER
            .decode(job["hex"].as_str().ok_or("Missing challenge")?.as_bytes())?
            .try_into()
            .map_err(|_| "Bad challenge width")?;
        let bits = u32::try_from(job["bits"].as_u64().ok_or("Missing difficulty")?)?;
        if !(1..32).contains(&bits) {
            return Err("Bad difficulty".into());
        }
        Ok(Self {
            work,
            challenge,
            start,
            count,
            shift: 32 - bits,
        })
    }

    fn words(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(44);
        for chunk in self.challenge.as_chunks::<4>().0 {
            bytes.extend(chunk.iter().rev());
        }
        for n in [self.start, self.count, self.shift] {
            bytes.extend(n.to_le_bytes());
        }
        bytes
    }

    fn check(&self, bytes: &[u8]) -> Result<Option<u32>> {
        if bytes.len() != REPORT_SIZE as usize {
            return Err("Truncated GPU report".into());
        }
        let digest = Sha256::new()
            .chain_update(self.challenge)
            .chain_update(self.start.to_be_bytes())
            .finalize();
        let (actual, _) = bytes[4..].as_chunks::<4>();
        let (expected, _) = digest.as_chunks::<4>();
        for (raw, word) in actual.iter().zip(expected) {
            if raw.iter().rev().ne(word) {
                return Err("GPU digest mismatch".into());
            }
        }
        let offset = u32::from_le_bytes(bytes[..4].try_into()?);
        if offset == u32::MAX {
            return Ok(None);
        }
        let candidate = self.start.wrapping_add(offset);
        self.work.verify_gpu(self.start, self.count, candidate)?;
        Ok(Some(candidate))
    }
}

struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    info: wgpu::AdapterInfo,
}

impl Gpu {
    fn open(name: &str) -> Result<Self> {
        let mut descriptor = wgpu::InstanceDescriptor::new_without_display_handle();
        descriptor.backends = match name {
            "auto" => Backends::VULKAN | Backends::DX12 | Backends::METAL,
            "vulkan" => Backends::VULKAN,
            "dx12" => Backends::DX12,
            "metal" => Backends::METAL,
            _ => return Err("Unknown GPU backend".into()),
        };
        if !descriptor
            .backends
            .intersects(wgpu::Instance::enabled_backend_features())
        {
            return Err("Unsupported backend for this platform".into());
        }
        let instance = wgpu::Instance::new(descriptor);
        let adapter = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            ..Default::default()
        }))?;
        let info = adapter.get_info();
        if !matches!(
            info.device_type,
            wgpu::DeviceType::DiscreteGpu | wgpu::DeviceType::IntegratedGpu
        ) {
            return Err("Select a hardware GPU".into());
        }
        let (device, queue) = block_on(adapter.request_device(&Default::default()))?;
        let validation = device.push_error_scope(wgpu::ErrorFilter::Validation);
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: None,
            source: wgpu::ShaderSource::Wgsl(kernel()?.into()),
        });
        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: None,
            layout: None,
            module: &module,
            entry_point: Some("scan"),
            compilation_options: Default::default(),
            cache: None,
        });
        if let Some(error) = block_on(validation.pop()) {
            return Err(error.into());
        }
        Ok(Self {
            device,
            queue,
            pipeline,
            info,
        })
    }

    fn scan(&self, batch: &Batch<'_>) -> Result<Option<u32>> {
        let validation = self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let buffer = |size, usage| {
            self.device.create_buffer(&wgpu::BufferDescriptor {
                label: None,
                size,
                usage,
                mapped_at_creation: false,
            })
        };
        let storage = BufferUsages::STORAGE | BufferUsages::COPY_DST;
        let input = buffer(44, storage);
        let output = buffer(REPORT_SIZE, storage | BufferUsages::COPY_SRC);
        let readback = buffer(REPORT_SIZE, BufferUsages::MAP_READ | BufferUsages::COPY_DST);
        self.queue.write_buffer(&input, 0, &batch.words());
        self.queue.write_buffer(&output, 0, &u32::MAX.to_le_bytes());
        let bind = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: None,
            layout: &self.pipeline.get_bind_group_layout(0),
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: input.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: output.as_entire_binding(),
                },
            ],
        });
        let mut encoder = self.device.create_command_encoder(&Default::default());
        {
            let mut pass = encoder.begin_compute_pass(&Default::default());
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &bind, &[]);
            pass.dispatch_workgroups(batch.count.div_ceil(64), 1, 1);
        }
        encoder.copy_buffer_to_buffer(&output, 0, &readback, 0, REPORT_SIZE);
        let ticket = self
            .queue
            .submit([encoder.finish()])
            .ok_or("GPU submission rejected")?;
        if let Some(error) = block_on(validation.pop()) {
            return Err(error.into());
        }
        let slice = readback.slice(..);
        let (tx, rx) = mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |result| {
            let _ = tx.send(result);
        });
        self.device.poll(wgpu::PollType::Wait {
            submission_index: Some(ticket),
            timeout: Some(Duration::from_secs(10)),
        })?;
        rx.recv_timeout(Duration::from_secs(1))??;
        let report = slice.get_mapped_range()?.to_vec();
        readback.unmap();
        batch.check(&report)
    }
}

// Shared public interoperability vector from miners/proof.test.mjs.
fn vector() -> Result<Work> {
    Work::parse(&serde_json::to_vec(&json!({
        "format":"OTH-WORK-1","network":"1".repeat(64),
        "from":"OTHWwI4cOsWgJp7KsWr5PxUyIfYo4JyX64sUnYhFuErC7fKy7WuAuNqHsRbLg",
        "nonce":1,"epoch":0
    }))?)
}

fn file(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(2049));
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("Expected a regular file".into());
    }
    file.take(2049).read_to_end(&mut data)?;
    if data.len() > 2048 {
        return Err("File too large".into());
    }
    Ok(data)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (work, pair, start, count, backend) = match args.as_slice() {
        [op, rest @ ..] if op == "self-test" && rest.len() <= 1 => {
            let gpu = Gpu::open(rest.first().map_or("auto", String::as_str))?;
            let work = vector()?;
            let cases = [
                (173410, 5),
                (131072, 65536),
                (173415, 1),
                (u32::MAX - 2, 65),
            ];
            for (start, count) in cases {
                // The CPU scanner rejects wrap-around while the GPU implements
                // the full wrapping u32 interval. Compare both segments in order.
                let first = u64::from(count).min(u64::from(u32::MAX - start) + 1);
                let stop = AtomicBool::new(false);
                let mut expected = work.search_range(start, first, 1, &stop)?;
                if expected.is_none() && first < u64::from(count) {
                    expected = work.search_range(0, u64::from(count) - first, 1, &stop)?;
                }
                if gpu.scan(&Batch::new(&work, start, count)?)? != expected {
                    return Err("CPU and GPU disagree".into());
                }
            }
            println!(
                "{}",
                json!({"device":gpu.info.name,"backend":format!("{:?}",gpu.info.backend),"passed":cases.len()})
            );
            return Ok(());
        }
        [op, path, start, count, rest @ ..] if op == "scan" && rest.len() <= 1 => {
            (Work::parse(&file(path)?)?, None, start, count, rest)
        }
        [op, path, genesis, start, count, rest @ ..] if op == "paired" && rest.len() <= 1 => {
            let data = file(path)?;
            (
                gpu_work(&data, genesis)?,
                Some((data, genesis)),
                start,
                count,
                rest,
            )
        }
        [op] if op == "--help" => {
            println!("{COMMANDS}");
            return Ok(());
        }
        _ => return Err(COMMANDS.into()),
    };
    let batch = Batch::new(&work, start.parse()?, count.parse()?)?;
    let gpu = Gpu::open(backend.first().map_or("auto", String::as_str))?;
    let solution = gpu.scan(&batch)?;
    if let (Some((data, genesis)), Some(hit)) = (&pair, solution) {
        return_gpu(data, genesis, &work, batch.start, batch.count, hit)?;
    }
    println!(
        "{}",
        json!({"device":gpu.info.name,"backend":format!("{:?}",gpu.info.backend),
        "start":batch.start,"count":batch.count,"solution":solution,"submitted":pair.is_some()&&solution.is_some()})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_wrong_digest_interval_and_target() {
        let work = vector().unwrap();
        assert!(kernel().unwrap().contains("fn scan("));
        assert!(Batch::new(&work, 0, 0).is_err());
        assert!(Batch::new(&work, 0, 65537).is_err());
        let batch = Batch::new(&work, 173410, 6).unwrap();
        assert_eq!(batch.words().len(), 44);
        let mut output = 5u32.to_le_bytes().to_vec();
        let mut input = batch.challenge.to_vec();
        input.extend(batch.start.to_be_bytes());
        for word in Sha256::digest(input).as_chunks::<4>().0 {
            output.extend(word.iter().rev());
        }
        assert_eq!(batch.check(&output).unwrap(), Some(173415));
        assert!(batch.check(&output[1..]).is_err());
        output[20] ^= 1;
        assert!(batch.check(&output).is_err());
        output[20] ^= 1;
        for bad in [0u32, 6, 7] {
            output[..4].copy_from_slice(&bad.to_le_bytes());
            assert!(batch.check(&output).is_err());
        }
    }
}
