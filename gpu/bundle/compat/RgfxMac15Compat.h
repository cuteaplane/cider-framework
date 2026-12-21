// SPDX-License-Identifier: GPL-3.0-or-later
//
// RgfxMac15Compat.h: 在 macOS 15 SDK 上交叉编译 reims-graphics.bundle 时，
// 为 macOS 26 / Metal 4 新增类型提供按 ABI 宽度对齐的前向声明与枚举桩。
// 在 macOS 15 客体上这些新 selector 不会被调用（或经由 respondsToSelector: 保护）。
#ifndef RGFX_MAC15_COMPAT_H_
#define RGFX_MAC15_COMPAT_H_

#import <Metal/Metal.h>
#include <Availability.h>

#if __MAC_OS_X_VERSION_MAX_ALLOWED < 260000

typedef NSUInteger MTLStages;
typedef NSInteger MTLBufferSparseTier;
typedef NSInteger MTLTextureSparseTier;
typedef NSInteger MTLTensorPlaneType;
typedef NSInteger MTL4CounterHeapType;
typedef NSInteger MTL4BlendState;
typedef NSInteger MTL4IndirectCommandBufferSupportState;
typedef NSInteger MTL4LogicalToPhysicalColorAttachmentMappingState;
typedef NSInteger MTL4AlphaToCoverageState;
typedef NSInteger MTL4AlphaToOneState;
typedef NSInteger MTLForwardProgressUsage;

enum {
  MTLBufferSparseTierNone = 0,
  MTLTextureSparseTierNone = 0,
  MTLTensorErrorInternalError = 1,
};

// macOS 15 的 Metal.framework 不导出 MTLTensorDomain；定义成常量字符串避免产生外部未解析符号。
#define MTLTensorDomain @"MTLTensorErrorDomain"

@protocol MTLTensor;
@protocol MTLTextureViewPool;
@protocol MTL4ArgumentTable;
@protocol MTL4BinaryFunction;
@protocol MTL4CommandAllocator;
@protocol MTL4CommandQueue;
@protocol MTL4CommandBuffer;
@protocol MTL4Compiler;
@protocol MTL4CounterHeap;
@protocol MTL4Archive;
@protocol MTL4PipelineDataSetSerializer;
@protocol MTL4CommitFeedback;
@protocol MTL4ComputeCommandEncoder;
@protocol MTL4RenderCommandEncoder;
@protocol MTL4MachineLearningCommandEncoder;
@protocol MTL4MachineLearningPipelineState;

@interface MTLTextureViewDescriptor : NSObject <NSCopying>
@property(nonatomic) MTLPixelFormat pixelFormat;
@property(nonatomic) MTLTextureType textureType;
@property(nonatomic) NSRange levelRange;
@property(nonatomic) NSRange sliceRange;
@property(nonatomic) MTLTextureSwizzleChannels swizzle;
@property(nonatomic) float minLOD;
@end

@interface MTLFunctionReflection : NSObject
@property(readonly, nonatomic, nonnull) NSArray<id<MTLBinding>> *bindings;
@end

@interface MTLRenderPassDescriptor (RgfxMac15Compat)
@property(nonatomic) NSInteger visibilityResultType;
@end

@interface MTLSamplerDescriptor (RgfxMac15Compat)
@property(nonatomic) NSUInteger reductionMode;
@property(nonatomic) float lodBias;
@end

@interface MTLMeshRenderPipelineDescriptor (RgfxMac15Compat)
@property(nonatomic) MTLSize requiredThreadsPerObjectThreadgroup;
@property(nonatomic) MTLSize requiredThreadsPerMeshThreadgroup;
@end

@interface MTLComputePipelineDescriptor (RgfxMac15Compat)
@property(nonatomic) MTLSize requiredThreadsPerThreadgroup;
@property(nonatomic) MTLForwardProgressUsage forwardProgressUsage;
@end

@interface NSObject (RgfxMac15LibraryCompat)
- (nullable MTLFunctionReflection *)reflectionForFunctionWithName:(nonnull NSString *)functionName;
@end

@class MTLTensorDescriptor;
@class MTLTensorExtents;
@class MTLTensorBufferAttachments;
@class MTLResourceViewPoolDescriptor;
@class MTLLogicalToPhysicalColorAttachmentMap;
@class MTL4ArgumentTableDescriptor;
@class MTL4CommandAllocatorDescriptor;
@class MTL4CommandQueueDescriptor;
@class MTL4CommandBufferOptions;
@class MTL4CompilerDescriptor;
@class MTL4CounterHeapDescriptor;
@class MTL4PipelineDescriptor;
@class MTL4PipelineOptions;
@class MTL4RenderPipelineDescriptor;
@class MTL4RenderPipelineBinaryFunctionsDescriptor;
@class MTL4ComputePipelineDescriptor;
@class MTL4TileRenderPipelineDescriptor;
@class MTL4MeshRenderPipelineDescriptor;
@class MTL4MachineLearningPipelineDescriptor;
@class MTL4CommitOptions;
@class MTL4RenderPassDescriptor;
@class MTL4LibraryDescriptor;
@class MTL4FunctionDescriptor;
@class MTL4SpecializedFunctionDescriptor;
@class MTL4StitchedFunctionDescriptor;
@class MTL4BinaryFunctionDescriptor;
@class MTL4LibraryFunctionDescriptor;
@class MTL4PipelineDataSetSerializerDescriptor;
@class MTL4CompilerTaskOptions;
@class MTL4BufferRange;

#endif  // __MAC_OS_X_VERSION_MAX_ALLOWED < 260000
#endif  // RGFX_MAC15_COMPAT_H_
